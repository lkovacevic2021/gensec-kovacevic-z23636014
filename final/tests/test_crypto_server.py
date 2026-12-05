"""Tests for the local cryptographic source auditor."""

import json
import os
import subprocess
from pathlib import Path

import pytest

import crypto_server as auditor


@pytest.fixture
def authorized_directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Configure a temporary project as the only authorized audit root."""
    project = tmp_path / "authorized-project"
    project.mkdir()
    monkeypatch.setenv(auditor.AUTHORIZED_DIRECTORY_ENV, str(project))
    return project


def test_detects_weak_crypto_and_sensitive_random(
    authorized_directory: Path,
) -> None:
    (authorized_directory / "crypto.py").write_text(
        "import hashlib as hashes\n"
        "from hashlib import sha1 as old_hash\n"
        "from Crypto.Cipher import DES as LegacyDES, ARC4\n"
        "from Crypto.Hash import MD5 as LegacyMD5\n"
        "import random as weak_random\n"
        "api_token = weak_random.getrandbits(256)\n"
        'legacy_md5 = hashes.md5(b"data")\n'
        'legacy_sha1 = old_hash(b"data")\n'
        'cipher_des = LegacyDES.new(b"12345678", 1)\n'
        'cipher_rc4 = ARC4.new(b"key")\n'
        'dynamic_md5 = hashes.new("MD5", b"data")\n'
        'legacy_module_md5 = LegacyMD5.new(data=b"data")\n',
        encoding="utf-8",
    )

    result = auditor.audit_project(".")
    kinds = {finding["vulnerability_type"] for finding in result["findings"]}

    assert result["status"] == "ok"
    assert {
        "weak_hash_md5",
        "weak_hash_sha1",
        "deprecated_cipher_des",
        "deprecated_cipher_rc4",
        "insecure_random",
    } <= kinds
    assert all(finding["confidence"] == "potential" for finding in result["findings"])
    assert all(finding["recommended_alternative"] for finding in result["findings"])
    assert all(finding["filename"] == "crypto.py" for finding in result["findings"])
    assert all(finding["line_number"] > 0 for finding in result["findings"])


def test_detects_disabled_verification_and_old_tls_protocols(
    authorized_directory: Path,
) -> None:
    (authorized_directory / "tls.py").write_text(
        "import requests\n"
        "import ssl\n"
        "requests.get(url, verify=False)\n"
        "context = ssl._create_unverified_context()\n"
        "context.verify_mode = ssl.CERT_NONE\n"
        "context.check_hostname = False\n"
        "legacy = ssl.SSLContext(ssl.PROTOCOL_TLSv1)\n"
        'legacy_connect(host, ssl_version="TLSv1.1")\n'
        "custom_client.get(url, verify=False)\n",
        encoding="utf-8",
    )

    result = auditor.audit_project(".")
    verification = [
        finding
        for finding in result["findings"]
        if finding["vulnerability_type"] == "tls_verification_disabled"
    ]
    old_tls = [
        finding
        for finding in result["findings"]
        if finding["vulnerability_type"] == "outdated_tls_protocol"
    ]

    assert result["status"] == "ok"
    assert len(verification) == 5
    assert sum(finding["confidence"] == "confirmed" for finding in verification) == 4
    assert sum(finding["confidence"] == "potential" for finding in verification) == 1
    assert len(old_tls) == 2
    assert sum(finding["confidence"] == "confirmed" for finding in old_tls) == 1
    assert sum(finding["confidence"] == "potential" for finding in old_tls) == 1
    assert all(finding["severity"] == "high" for finding in verification + old_tls)


def test_secure_practices_and_non_security_random_are_not_reported(
    authorized_directory: Path,
) -> None:
    (authorized_directory / "secure.py").write_text(
        "import hashlib\n"
        "import random\n"
        "import requests\n"
        "import secrets\n"
        "import ssl\n"
        'digest = hashlib.sha256(b"data").hexdigest()\n'
        "key = secrets.token_bytes(32)\n"
        "measurement = random.random()\n"
        "monkey = random.random()\n"
        "context = ssl.create_default_context()\n"
        "requests.get(url, verify=True)\n",
        encoding="utf-8",
    )

    result = auditor.audit_project(".")

    assert result["status"] == "ok"
    assert result["findings"] == []


def test_restricts_paths_and_skips_non_python_excluded_and_invalid_files(
    authorized_directory: Path,
    tmp_path: Path,
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "outside.py").write_text(
        "import hashlib\nhashlib.md5(b'data')",
        encoding="utf-8",
    )
    for directory in (".venv", ".git"):
        excluded = authorized_directory / directory
        excluded.mkdir()
        (excluded / "excluded.py").write_text(
            "import hashlib\nhashlib.md5(b'data')",
            encoding="utf-8",
        )
    (authorized_directory / "snippet.txt").write_text(
        "import hashlib\nhashlib.md5(b'data')",
        encoding="utf-8",
    )
    (authorized_directory / "broken.py").write_text("def unfinished(:", encoding="utf-8")
    (authorized_directory / "binary.py").write_bytes(b"\x00hashlib.md5")
    (authorized_directory / "large.py").write_bytes(
        b"x" * (auditor.MAX_FILE_SIZE + 1)
    )

    outside_result = auditor.audit_project(str(outside))
    traversal_result = auditor.audit_project("../outside")
    result = auditor.audit_project(".")
    skipped = {item["filename"] for item in result["skipped_files"]}

    assert outside_result["status"] == "error"
    assert traversal_result["status"] == "error"
    assert result["status"] == "partial"
    assert not result["findings"]
    assert skipped == {"binary.py", "broken.py", "large.py"}
    assert "outside.py" not in json.dumps(result)


def test_handles_missing_authorization_and_invalid_scan_directory(
    authorized_directory: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    missing_directory = auditor.audit_project("missing")
    monkeypatch.delenv(auditor.AUTHORIZED_DIRECTORY_ENV)
    missing_authorization = auditor.audit_project(".")

    assert missing_directory["status"] == "error"
    assert missing_authorization["status"] == "error"
    assert not missing_directory["findings"]
    assert not missing_authorization["findings"]


def test_enforces_file_and_finding_limits(
    authorized_directory: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    (authorized_directory / "one.py").write_text(
        "import hashlib\nhashlib.md5(b'one')\n",
        encoding="utf-8",
    )
    (authorized_directory / "two.py").write_text(
        "import hashlib\nhashlib.sha1(b'two')\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(auditor, "MAX_FILES_SCANNED", 1)

    file_limited = auditor.audit_project(".")
    assert file_limited["status"] == "partial"
    assert len(file_limited["findings"]) == 1
    assert any(
        "file scan limit" in item["reason"].lower()
        for item in file_limited["skipped_files"]
    )

    (authorized_directory / "one.py").write_text(
        "import hashlib\n"
        "hashlib.md5(b'one')\n"
        "hashlib.sha1(b'two')\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(auditor, "MAX_FILES_SCANNED", 10)
    monkeypatch.setattr(auditor, "MAX_FINDINGS", 1)

    finding_limited = auditor.audit_project(".")
    assert finding_limited["status"] == "partial"
    assert len(finding_limited["findings"]) == 1
    assert any(
        "finding limit" in item["reason"].lower()
        for item in finding_limited["skipped_files"]
    )


def test_skips_windows_junctions(
    authorized_directory: Path,
    tmp_path: Path,
) -> None:
    if os.name != "nt":
        pytest.skip("Windows junctions are Windows-specific")
    outside = tmp_path / "junction-target"
    outside.mkdir()
    (outside / "outside.py").write_text(
        "import hashlib\nhashlib.md5(b'data')",
        encoding="utf-8",
    )
    junction = authorized_directory / "junction"
    created = subprocess.run(
        ["cmd.exe", "/c", "mklink", "/J", str(junction), str(outside)],
        capture_output=True,
        text=True,
        check=False,
    )
    if created.returncode:
        pytest.skip(f"Could not create a temporary junction: {created.stderr.strip()}")

    result = auditor.audit_project(".")

    assert result["status"] == "partial"
    assert not result["findings"]
    assert any(item["filename"] == "junction" for item in result["skipped_files"])
