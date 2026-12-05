"""Tests for the local credential scanner."""

import json
import os
import subprocess
from pathlib import Path

import pytest

import credential_server as scanner


@pytest.fixture
def authorized_directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Configure a temporary project as the only authorized scan root."""
    project = tmp_path / "authorized-project"
    project.mkdir()
    monkeypatch.setenv(scanner.AUTHORIZED_DIRECTORY_ENV, str(project))
    return project


def test_detects_and_redacts_credentials(authorized_directory: Path) -> None:
    secrets = [
        "synthetic-api-key-123",
        "synthetic-password-456",
        "synthetic-access-token-789",
        "synthetic-private-key-abc",
    ]
    (authorized_directory / "settings.py").write_text(
        f'API_KEY = "{secrets[0]}"\n'
        f'password = "{secrets[1]}"\n'
        f'access_token = "{secrets[2]}"\n'
        f'private_key = "{secrets[3]}"\n',
        encoding="utf-8",
    )

    result = scanner.scan_project(".")

    assert result["status"] == "ok"
    assert [
        (finding["line_number"], finding["credential_type"])
        for finding in result["findings"]
    ] == [
        (1, "API key"),
        (2, "password"),
        (3, "access token"),
        (4, "private key"),
    ]
    assert all(finding["redacted_value"] == "[REDACTED]" for finding in result["findings"])
    assert all(finding["recommendation"] for finding in result["findings"])
    assert all(secret not in json.dumps(result) for secret in secrets)


def test_rejects_paths_outside_authorized_root(
    authorized_directory: Path,
    tmp_path: Path,
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "source.py").write_text('password = "synthetic-outside-secret"', encoding="utf-8")

    absolute_result = scanner.scan_project(str(outside))
    relative_result = scanner.scan_project("../outside")

    assert absolute_result["status"] == "error"
    assert relative_result["status"] == "error"
    assert not absolute_result["findings"]
    assert not relative_result["findings"]


def test_skips_virtual_environments_git_binary_and_oversized_files(
    authorized_directory: Path,
) -> None:
    for directory in (".venv", "venv", ".git"):
        skipped_directory = authorized_directory / directory
        skipped_directory.mkdir()
        (skipped_directory / "source.py").write_text(
            'password = "synthetic-skipped-secret"',
            encoding="utf-8",
        )
    (authorized_directory / "binary.dat").write_bytes(b"\x00password=synthetic-binary-secret")
    (authorized_directory / "oversized.txt").write_bytes(
        b"x" * (scanner.MAX_FILE_SIZE + 1)
    )

    result = scanner.scan_project(".")
    skipped = {item["filename"]: item["reason"] for item in result["skipped_files"]}

    assert result["status"] == "partial"
    assert set(skipped) == {"binary.dat", "oversized.txt"}
    assert not result["findings"]
    assert "synthetic-skipped-secret" not in json.dumps(result)
    assert "synthetic-binary-secret" not in json.dumps(result)


def test_skips_symbolic_links_to_outside_directory(
    authorized_directory: Path,
    tmp_path: Path,
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "source.py").write_text('password = "synthetic-linked-secret"', encoding="utf-8")
    link = authorized_directory / "linked"
    try:
        link.symlink_to(outside, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"Creating a symbolic link is not permitted: {exc}")

    result = scanner.scan_project(".")
    linked_scan = scanner.scan_project("linked")

    assert not result["findings"]
    assert result["status"] == "partial"
    assert any(item["filename"] == "linked" for item in result["skipped_files"])
    assert linked_scan["status"] == "error"
    assert "synthetic-linked-secret" not in json.dumps(result)


@pytest.mark.skipif(os.name != "nt", reason="Windows junctions are Windows-specific")
def test_skips_windows_junctions(
    authorized_directory: Path,
    tmp_path: Path,
) -> None:
    outside = tmp_path / "junction-target"
    outside.mkdir()
    (outside / "source.py").write_text(
        'password = "synthetic-junction-secret"',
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

    result = scanner.scan_project(".")

    assert not result["findings"]
    assert result["status"] == "partial"
    assert any(item["filename"] == "junction" for item in result["skipped_files"])
    assert "synthetic-junction-secret" not in json.dumps(result)


def test_handles_invalid_paths_and_missing_authorization(
    authorized_directory: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    missing_directory = scanner.scan_project("missing")
    file_path = authorized_directory / "not-a-directory"
    file_path.write_text("plain text", encoding="utf-8")
    file_result = scanner.scan_project(str(file_path))

    monkeypatch.delenv(scanner.AUTHORIZED_DIRECTORY_ENV)
    unconfigured = scanner.scan_project(".")
    monkeypatch.setenv(scanner.AUTHORIZED_DIRECTORY_ENV, str(authorized_directory / "missing"))
    invalid_root = scanner.scan_project(".")

    assert missing_directory["status"] == "error"
    assert file_result["status"] == "error"
    assert unconfigured["status"] == "error"
    assert invalid_root["status"] == "error"
    assert not missing_directory["findings"]
    assert not unconfigured["findings"]


def test_limits_total_files_scanned(
    authorized_directory: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for index in range(3):
        (authorized_directory / f"source-{index}.py").write_text(
            f'password = "synthetic-password-{index}"',
            encoding="utf-8",
        )
    monkeypatch.setattr(scanner, "MAX_FILES_SCANNED", 2)

    result = scanner.scan_project(".")

    assert len(result["findings"]) == 2
    assert result["status"] == "partial"
    assert any("File scan limit" in item["reason"] for item in result["skipped_files"])


def test_limits_findings_returned(
    authorized_directory: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    (authorized_directory / "many.py").write_text(
        'password = "synthetic-password-1"\n'
        'api_key = "synthetic-api-key-2"\n'
        'access_token = "synthetic-token-3"\n',
        encoding="utf-8",
    )
    monkeypatch.setattr(scanner, "MAX_FINDINGS", 2)

    result = scanner.scan_project(".")

    assert len(result["findings"]) == 2
    assert result["status"] == "partial"
    assert any("Finding limit" in item["reason"] for item in result["skipped_files"])
