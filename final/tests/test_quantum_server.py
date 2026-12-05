"""Tests for the local post-quantum readiness auditor."""

import json
from pathlib import Path

import pytest

import quantum_server as auditor


@pytest.fixture
def authorized_directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Configure a temporary project as the only authorized audit root."""
    project = tmp_path / "authorized-project"
    project.mkdir()
    monkeypatch.setenv(auditor.AUTHORIZED_DIRECTORY_ENV, str(project))
    return project


def test_finds_classical_public_key_algorithms_as_future_risks(
    authorized_directory: Path,
) -> None:
    (authorized_directory / "keys.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa, ec, dsa, dh\n"
        "rsa.generate_private_key(public_exponent=65537, key_size=3072)\n"
        "ec.generate_private_key(ec.SECP384R1())\n"
        "private_key.exchange(ec.ECDH(), peer_key)\n"
        "private_key.sign(data, ec.ECDSA(signature_hash))\n"
        "dsa.generate_private_key(key_size=3072)\n"
        "dh.generate_parameters(generator=2, key_size=2048)\n",
        encoding="utf-8",
    )

    result = auditor.audit_quantum_readiness(".")
    findings = {
        finding["algorithm"]: finding
        for finding in result["findings"]
        if finding["risk_category"] == "future_quantum_risk"
    }

    assert result["status"] == "ok"
    assert {"RSA", "ECC", "ECDSA", "ECDH", "DSA", "Diffie-Hellman"} <= findings.keys()
    assert all(finding["line_number"] > 0 for finding in findings.values())
    assert all("future" in finding["explanation"].lower() for finding in findings.values())
    assert all(
        "not evidence" in finding["explanation"].lower()
        or "not mean" in finding["explanation"].lower()
        or "not currently broken" in finding["explanation"].lower()
        for finding in findings.values()
    )
    assert "FIPS 203" in findings["ECDH"]["recommended_alternative"]
    assert "FIPS 204" in findings["ECDSA"]["recommended_alternative"]
    assert "FIPS 205" in findings["DSA"]["recommended_alternative"]


def test_recognizes_post_quantum_algorithms_without_claiming_guaranteed_security(
    authorized_directory: Path,
) -> None:
    (authorized_directory / "pqc.py").write_text(
        "from pqcrypto.kem.ml_kem_768 import generate_keypair\n"
        "from pqcrypto.sign.ml_dsa_65 import sign\n"
        "from pqcrypto.sign.slh_dsa_sha2_128s import verify\n"
        'selected = "ML-KEM-768"\n',
        encoding="utf-8",
    )

    result = auditor.audit_quantum_readiness(".")
    findings = {
        finding["algorithm"]: finding
        for finding in result["findings"]
        if finding["risk_category"] == "post_quantum_reference"
    }

    assert result["status"] == "ok"
    assert {"ML-KEM", "ML-DSA", "SLH-DSA"} <= findings.keys()
    assert "FIPS 203" in findings["ML-KEM"]["explanation"]
    assert "FIPS 204" in findings["ML-DSA"]["explanation"]
    assert "FIPS 205" in findings["SLH-DSA"]["explanation"]
    assert all(
        "does not validate" in findings[algorithm]["explanation"].lower()
        for algorithm in ("ML-KEM", "ML-DSA", "SLH-DSA")
    )
    assert all(finding["migration_priority"] == "informational" for finding in findings.values())
    assert not any(
        finding["algorithm"] == "DSA"
        and finding["risk_category"] == "future_quantum_risk"
        for finding in result["findings"]
    )


@pytest.mark.parametrize(
    "identifier",
    ["ML-DSA", "ML_DSA_65", "SLH-DSA", "SLH_DSA_SHA2_128S"],
)
def test_post_quantum_signature_names_are_not_classical_dsa(
    identifier: str,
) -> None:
    assert "DSA" not in auditor._classical_algorithms(identifier)


def test_reports_crypto_dependencies_as_review_items(
    authorized_directory: Path,
) -> None:
    (authorized_directory / "dependencies.py").write_text(
        "import cryptography\n"
        "from Crypto.Cipher import AES\n"
        "import ecdsa\n",
        encoding="utf-8",
    )

    result = auditor.audit_quantum_readiness(".")
    dependency_findings = [
        finding
        for finding in result["findings"]
        if finding["risk_category"] == "dependency_review"
    ]

    assert {finding["algorithm"] for finding in dependency_findings} == {
        "cryptography dependency",
        "PyCryptodome dependency",
        "ecdsa dependency",
    }
    assert all(finding["migration_priority"] == "medium" for finding in dependency_findings)
    assert all(
        "import alone does not prove" in finding["explanation"]
        for finding in dependency_findings
    )


def test_restricts_scope_skips_excluded_paths_and_never_executes_source(
    authorized_directory: Path,
    tmp_path: Path,
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "outside.py").write_text("import rsa", encoding="utf-8")
    for directory in (".venv", ".git"):
        excluded = authorized_directory / directory
        excluded.mkdir()
        (excluded / "excluded.py").write_text("import rsa", encoding="utf-8")
    sentinel = authorized_directory / "must-not-exist"
    (authorized_directory / "runtime.py").write_text(
        "from pathlib import Path\n"
        f"Path({str(sentinel)!r}).write_text('executed')\n"
        "import rsa\n",
        encoding="utf-8",
    )
    (authorized_directory / "notes.txt").write_text("import rsa", encoding="utf-8")

    outside_result = auditor.audit_quantum_readiness(str(outside))
    traversal_result = auditor.audit_quantum_readiness("../outside")
    result = auditor.audit_quantum_readiness(".")

    assert outside_result["status"] == "error"
    assert traversal_result["status"] == "error"
    assert result["status"] == "ok"
    assert not sentinel.exists()
    assert all(finding["filename"] == "runtime.py" for finding in result["findings"])
    assert "outside.py" not in json.dumps(result)


def test_handles_invalid_authorization_and_applies_resource_limits(
    authorized_directory: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    (authorized_directory / "one.py").write_text("import rsa", encoding="utf-8")
    (authorized_directory / "two.py").write_text("import ecdsa", encoding="utf-8")
    monkeypatch.setattr(auditor, "MAX_FILES_SCANNED", 1)

    limited = auditor.audit_quantum_readiness(".")
    assert limited["status"] == "partial"
    assert any("file scan limit" in item["reason"].lower() for item in limited["skipped_files"])

    monkeypatch.setattr(auditor, "MAX_FILES_SCANNED", 10)
    monkeypatch.setattr(auditor, "MAX_FINDINGS", 1)
    finding_limited = auditor.audit_quantum_readiness(".")
    assert finding_limited["status"] == "partial"
    assert len(finding_limited["findings"]) == 1
    assert any(
        "finding limit" in item["reason"].lower()
        for item in finding_limited["skipped_files"]
    )

    monkeypatch.delenv(auditor.AUTHORIZED_DIRECTORY_ENV)
    unconfigured = auditor.audit_quantum_readiness(".")
    assert unconfigured["status"] == "error"
    assert not unconfigured["findings"]
