"""Local credential scanner exposed as a FastMCP tool.

Set ``CRYPTOGUARD_AUTHORIZED_DIRECTORY`` to the project directory that may be
scanned. Tool requests are restricted to that directory and its descendants.
"""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path
from typing import TypedDict

from fastmcp import FastMCP

MAX_FILE_SIZE = 1_000_000
MAX_FILES_SCANNED = 10_000
MAX_FINDINGS = 1_000
AUTHORIZED_DIRECTORY_ENV = "CRYPTOGUARD_AUTHORIZED_DIRECTORY"
SKIP_DIRECTORY_NAMES = {
    ".git",
    ".hg",
    ".mypy_cache",
    ".nox",
    ".pytest_cache",
    ".svn",
    ".tox",
    ".venv",
    "__pycache__",
    "env",
    "node_modules",
    "venv",
    "virtualenv",
}

CREDENTIAL_ASSIGNMENT = re.compile(
    r"""(?ix)
    (?<![A-Za-z0-9_])
    (?P<key>
        private[_-]?key|client[_-]?secret|api[_-]?key|secret[_-]?key|
        access[_-]?token|auth[_-]?token|refresh[_-]?token|token|
        password|passwd|secret
    )
    (?![A-Za-z0-9_])
    \s*["']?\s*(?:=|:)\s*
    (?P<value>"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;#}\]]+)
    """
)
PRIVATE_KEY_HEADER = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
)
KNOWN_TOKEN_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), "API key"),
    (
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
        "access token",
    ),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "access token"),
    (re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"), "API key"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "API key"),
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"),
        "access token",
    ),
)
PLACEHOLDER_VALUES = {
    "changeme",
    "change-me",
    "example",
    "placeholder",
    "replace-me",
    "replace_me",
    "your-api-key",
    "your-password",
    "your-secret",
    "your-token",
}
PLACEHOLDER_EXPRESSION = re.compile(
    r"(?i)^(?:os\.)?getenv\s*\(|(?:os\.)?environ(?:\.get)?\s*[\[(]|"
    r"process\.env(?:\.|$)|secrets?\.(?:get|lookup)\s*\("
)
RECOMMENDATIONS = {
    "private key": (
        "critical",
        "Remove the key from source control, revoke or rotate it, and load a replacement "
        "from a protected secret store.",
    ),
    "password": (
        "high",
        "Remove the password from source control, rotate it, and retrieve it from a "
        "protected secret store or environment configuration.",
    ),
    "access token": (
        "high",
        "Revoke or rotate the token, remove it from source control, and load its "
        "replacement from a protected secret store.",
    ),
    "API key": (
        "high",
        "Revoke or rotate the API key, remove it from source control, and load its "
        "replacement from a protected secret store.",
    ),
}


class Finding(TypedDict):
    """A credential finding that never contains the matched value."""

    filename: str
    line_number: int
    credential_type: str
    severity: str
    redacted_value: str
    recommendation: str


class ScanResult(TypedDict):
    """Result returned by the MCP scanning tool."""

    status: str
    findings: list[Finding]
    skipped_files: list[dict[str, str]]
    error: str


mcp = FastMCP("CryptoGuard Credential Scanner")


def _resolve_authorized_directory() -> Path:
    """Return the explicitly configured scan root, or raise if invalid."""
    configured_directory = os.environ.get(AUTHORIZED_DIRECTORY_ENV, "").strip()
    if not configured_directory:
        raise ValueError(
            f"Set {AUTHORIZED_DIRECTORY_ENV} to the explicitly authorized project directory."
        )

    try:
        root = Path(configured_directory).expanduser().resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ValueError("The authorized project directory is invalid or inaccessible.") from exc

    if not root.is_dir():
        raise ValueError("The authorized project directory must be a directory.")
    return root


def _resolve_scan_directory(requested_directory: str, root: Path) -> Path:
    """Resolve a scan request and ensure it remains inside the authorized root."""
    if not requested_directory or not requested_directory.strip():
        raise ValueError("A project directory is required.")

    requested_path = Path(requested_directory).expanduser()
    if not requested_path.is_absolute():
        requested_path = root / requested_path

    try:
        if ".." in requested_path.parts:
            raise ValueError("Parent-directory components are not allowed.")
        candidate = Path(os.path.abspath(requested_path))
        relative_path = candidate.relative_to(root)
        if any(part.lower() in SKIP_DIRECTORY_NAMES for part in relative_path.parts):
            raise ValueError("The requested directory is excluded from scanning.")
        current = root
        for part in relative_path.parts:
            current /= part
            if _is_symlink_or_junction(current):
                raise ValueError("Symbolic links and junctions are not scanned.")
        candidate = candidate.resolve(strict=True)
        candidate.relative_to(root)
    except (OSError, RuntimeError, ValueError) as exc:
        raise ValueError(
            "The requested directory is invalid, excluded, linked, or outside the authorized "
            "project directory."
        ) from exc

    if not candidate.is_dir():
        raise ValueError("The requested project path must be a directory.")
    return candidate


def _is_symlink_or_junction(path: Path) -> bool:
    """Detect links and Windows reparse-point junctions, failing closed on errors."""
    try:
        if path.is_symlink():
            return True
        is_junction = getattr(path, "is_junction", None)
        if is_junction and is_junction():
            return True
        reparse_point = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
        return bool(path.lstat().st_file_attributes & reparse_point) if reparse_point else False
    except OSError:
        return True


def _credential_type(key: str) -> str:
    """Map a credential-like variable name to a user-facing type."""
    normalized_key = key.lower().replace("-", "_")
    if "private" in normalized_key:
        return "private key"
    if "password" in normalized_key or "passwd" in normalized_key:
        return "password"
    if "token" in normalized_key:
        return "access token"
    return "API key"


def _is_placeholder(value: str) -> bool:
    """Avoid reporting empty values and common non-secret examples."""
    normalized = value.strip().strip("\"'`").lower()
    return (
        len(normalized) < 4
        or normalized in PLACEHOLDER_VALUES
        or normalized.startswith(("your_", "your-", "<", "${", "$"))
        or PLACEHOLDER_EXPRESSION.match(normalized)
        or normalized in {"none", "null", "false", "true"}
    )


def _recommendation(credential_type: str) -> tuple[str, str]:
    """Return a severity and remediation advice for a credential type."""
    return RECOMMENDATIONS[credential_type]


def _make_finding(
    filename: str,
    line_number: int,
    credential_type: str,
) -> Finding:
    """Create a finding with no original credential material."""
    severity, recommendation = _recommendation(credential_type)
    return {
        "filename": filename,
        "line_number": line_number,
        "credential_type": credential_type,
        "severity": severity,
        "redacted_value": "[REDACTED]",
        "recommendation": recommendation,
    }


def _scan_text(filename: str, text: str, max_findings: int) -> list[Finding]:
    """Find likely hard-coded credentials in decoded text without returning values."""
    findings: list[Finding] = []
    seen: set[tuple[int, str]] = set()

    for line_number, line in enumerate(text.splitlines(), start=1):
        if PRIVATE_KEY_HEADER.search(line):
            seen.add((line_number, "private key"))
            findings.append(_make_finding(filename, line_number, "private key"))
            if len(findings) >= max_findings:
                break

        for match in CREDENTIAL_ASSIGNMENT.finditer(line):
            value = match.group("value")
            if _is_placeholder(value):
                continue
            credential_type = _credential_type(match.group("key"))
            finding_key = (line_number, credential_type)
            if finding_key not in seen:
                findings.append(_make_finding(filename, line_number, credential_type))
                seen.add(finding_key)
            if len(findings) >= max_findings:
                break
        if len(findings) >= max_findings:
            break

        for pattern, credential_type in KNOWN_TOKEN_PATTERNS:
            finding_key = (line_number, credential_type)
            if pattern.search(line) and finding_key not in seen:
                findings.append(_make_finding(filename, line_number, credential_type))
                seen.add(finding_key)
            if len(findings) >= max_findings:
                break

    return findings


def _scan_file(
    path: Path,
    relative_filename: str,
    max_findings: int,
) -> tuple[list[Finding], str]:
    """Read and scan a bounded UTF-8 text file, returning a skip reason if needed."""
    try:
        if _is_symlink_or_junction(path):
            return [], "Symbolic links and junctions are not scanned."
        file_stat = path.stat()
        if not stat.S_ISREG(file_stat.st_mode):
            return [], "Non-regular files are not scanned."
        if file_stat.st_size > MAX_FILE_SIZE:
            return [], f"File exceeds the {MAX_FILE_SIZE}-byte size limit."

        with path.open("rb") as source:
            contents = source.read(MAX_FILE_SIZE + 1)
        if len(contents) > MAX_FILE_SIZE:
            return [], f"File exceeds the {MAX_FILE_SIZE}-byte size limit."
        if b"\x00" in contents:
            return [], "Binary files are not scanned."

        try:
            text = contents.decode("utf-8-sig")
        except UnicodeDecodeError:
            return [], "File is not valid UTF-8 text."
    except OSError:
        return [], "File could not be read."

    return _scan_text(relative_filename, text, max_findings), ""


def scan_project(project_directory: str) -> ScanResult:
    """Scan a requested directory beneath the explicitly authorized project root."""
    result: ScanResult = {
        "status": "ok",
        "findings": [],
        "skipped_files": [],
        "error": "",
    }

    try:
        authorized_root = _resolve_authorized_directory()
        scan_directory = _resolve_scan_directory(project_directory, authorized_root)
    except ValueError as exc:
        result["status"] = "error"
        result["error"] = str(exc)
        return result

    def record_skip(path: Path, reason: str) -> None:
        try:
            relative_name = path.relative_to(authorized_root).as_posix()
        except ValueError:
            relative_name = "."
        result["skipped_files"].append({"filename": relative_name, "reason": reason})

    pending_directories = [scan_directory]
    files_scanned = 0
    limit_reached = False

    while pending_directories and not limit_reached:
        current_directory = pending_directories.pop()
        try:
            if _is_symlink_or_junction(current_directory):
                record_skip(current_directory, "Symbolic links and junctions are not scanned.")
                continue
            current_directory.resolve(strict=True).relative_to(authorized_root)
            with os.scandir(current_directory) as entries:
                for entry in entries:
                    file_path = Path(entry.path)
                    try:
                        if _is_symlink_or_junction(file_path):
                            record_skip(
                                file_path,
                                "Symbolic links and junctions are not scanned.",
                            )
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            if entry.name.lower() not in SKIP_DIRECTORY_NAMES:
                                pending_directories.append(file_path)
                            continue
                        if not entry.is_file(follow_symlinks=False):
                            continue
                        if files_scanned >= MAX_FILES_SCANNED:
                            record_skip(
                                file_path,
                                "File scan limit reached; remaining entries were not scanned.",
                            )
                            limit_reached = True
                            break

                        files_scanned += 1
                        resolved_file = file_path.resolve(strict=True)
                        resolved_file.relative_to(authorized_root)
                        relative_filename = resolved_file.relative_to(
                            authorized_root
                        ).as_posix()
                        remaining_findings = MAX_FINDINGS - len(result["findings"])
                        findings, skip_reason = _scan_file(
                            resolved_file,
                            relative_filename,
                            remaining_findings,
                        )
                        result["findings"].extend(findings)
                        if skip_reason:
                            record_skip(file_path, skip_reason)
                        if len(result["findings"]) >= MAX_FINDINGS:
                            record_skip(
                                file_path,
                                "Finding limit reached; remaining files were not scanned.",
                            )
                            limit_reached = True
                            break
                    except (OSError, RuntimeError, ValueError):
                        record_skip(
                            file_path,
                            "File is inaccessible or outside the authorized directory.",
                        )
        except (OSError, RuntimeError, ValueError):
            record_skip(current_directory, "Directory is inaccessible or outside the authorized directory.")

    if result["skipped_files"] or limit_reached:
        result["status"] = "partial"
    return result


@mcp.tool()
def scan_authorized_project(project_directory: str) -> ScanResult:
    """Scan source files in a configured, explicitly authorized project directory.

    ``CRYPTOGUARD_AUTHORIZED_DIRECTORY`` must be set before invoking this tool.
    The requested directory may be the authorized root or one of its descendants.
    """
    return scan_project(project_directory)


if __name__ == "__main__":
    mcp.run()
