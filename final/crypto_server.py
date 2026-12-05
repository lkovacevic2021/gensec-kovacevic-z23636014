"""Local Python cryptography auditor exposed as a FastMCP tool."""

from __future__ import annotations

import ast
import os
import re
import stat
from pathlib import Path
from typing import TypedDict

from fastmcp import FastMCP

from credential_server import (
    AUTHORIZED_DIRECTORY_ENV,
    MAX_FILE_SIZE,
    MAX_FILES_SCANNED,
    MAX_FINDINGS,
    SKIP_DIRECTORY_NAMES,
    _is_symlink_or_junction,
    _resolve_authorized_directory,
    _resolve_scan_directory,
)

SENSITIVE_WORDS = {
    "auth",
    "credential",
    "iv",
    "key",
    "nonce",
    "password",
    "salt",
    "secret",
    "session",
    "token",
}
INSECURE_RANDOM_METHODS = {
    "choice",
    "choices",
    "getrandbits",
    "randint",
    "randrange",
    "random",
    "randbytes",
    "sample",
    "shuffle",
    "uniform",
}
OLD_TLS_PROTOCOLS = {
    "PROTOCOL_SSLv2",
    "PROTOCOL_SSLv3",
    "PROTOCOL_TLSv1",
    "PROTOCOL_TLSv1_1",
}
TLS_VERSION_NAMES = {"SSLv3", "TLSv1", "TLSv1_1"}
FINDING_DETAILS = {
    "weak_hash_md5": (
        "medium",
        "MD5 is collision-broken and unsuitable for security-sensitive hashing. "
        "The surrounding use cannot be inferred from this call alone.",
        "Use SHA-256 or SHA-3 for general integrity checks, or Argon2id/scrypt for passwords.",
    ),
    "weak_hash_sha1": (
        "medium",
        "SHA-1 is collision-broken and unsuitable for security-sensitive hashing. "
        "The surrounding use cannot be inferred from this call alone.",
        "Use SHA-256 or SHA-3 for general integrity checks, or Argon2id/scrypt for passwords.",
    ),
    "deprecated_cipher_des": (
        "high",
        "DES and 3DES provide obsolete or inadequate security for new encryption.",
        "Use authenticated encryption such as AES-GCM or ChaCha20-Poly1305.",
    ),
    "deprecated_cipher_rc4": (
        "high",
        "RC4 is cryptographically broken and should not be used for encryption.",
        "Use authenticated encryption such as AES-GCM or ChaCha20-Poly1305.",
    ),
    "insecure_random": (
        "medium",
        "The standard pseudo-random generator is predictable and may be unsafe in this "
        "security-sensitive context.",
        "Use the secrets module, such as secrets.token_bytes() or secrets.token_urlsafe().",
    ),
    "tls_verification_disabled": (
        "high",
        "TLS certificate or hostname verification is explicitly disabled or may be disabled.",
        "Enable certificate verification and configure a trusted CA bundle instead.",
    ),
    "outdated_tls_protocol": (
        "high",
        "An obsolete TLS/SSL protocol version is explicitly selected.",
        "Use TLS 1.2 or newer; prefer a default client SSL context with TLS 1.3 support.",
    ),
}


def _contains_sensitive_word(value: str) -> bool:
    """Match security-related name components without flagging words like ``monkey``."""
    split_camel_case = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", value)
    words = re.split(r"[^a-zA-Z0-9]+", split_camel_case.lower())
    return bool(SENSITIVE_WORDS.intersection(words))


class Finding(TypedDict):
    """A cryptographic issue with a confidence label and remediation."""

    filename: str
    line_number: int
    vulnerability_type: str
    severity: str
    confidence: str
    explanation: str
    recommended_alternative: str


class AuditResult(TypedDict):
    """Structured result returned by the MCP audit tool."""

    status: str
    findings: list[Finding]
    skipped_files: list[dict[str, str]]
    error: str


class CryptoVisitor(ast.NodeVisitor):
    """Collect cryptographic API usage without executing source code."""

    def __init__(self, filename: str, max_findings: int) -> None:
        self.filename = filename
        self.max_findings = max_findings
        self.findings: list[Finding] = []
        self._seen: dict[tuple[int, str], Finding] = {}
        self._module_aliases: dict[str, str] = {}
        self._symbol_aliases: dict[str, str] = {}
        self._sensitive_context = False

    def scan(self, tree: ast.AST) -> list[Finding]:
        """Collect imports first so aliases are resolved during AST traversal."""
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    local_name = alias.asname or alias.name.split(".")[0]
                    self._module_aliases[local_name] = (
                        alias.name if alias.asname else alias.name.split(".")[0]
                    )
            elif isinstance(node, ast.ImportFrom) and node.module:
                for alias in node.names:
                    if alias.name != "*":
                        self._symbol_aliases[alias.asname or alias.name] = (
                            f"{node.module}.{alias.name}"
                        )
        self.visit(tree)
        return self.findings

    def visit(self, node: ast.AST) -> None:
        if len(self.findings) < self.max_findings:
            super().visit(node)

    def _resolve(self, node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return self._symbol_aliases.get(
                node.id,
                self._module_aliases.get(node.id, node.id),
            )
        if isinstance(node, ast.Attribute):
            return f"{self._resolve(node.value)}.{node.attr}"
        return ""

    def _add(self, vulnerability_type: str, line_number: int, confidence: str) -> None:
        key = (line_number, vulnerability_type)
        existing = self._seen.get(key)
        if existing:
            if confidence == "confirmed":
                existing["confidence"] = confidence
            return
        if len(self.findings) >= self.max_findings:
            return

        severity, explanation, alternative = FINDING_DETAILS[vulnerability_type]
        finding: Finding = {
            "filename": self.filename,
            "line_number": line_number,
            "vulnerability_type": vulnerability_type,
            "severity": severity,
            "confidence": confidence,
            "explanation": explanation,
            "recommended_alternative": alternative,
        }
        self._seen[key] = finding
        self.findings.append(finding)

    @staticmethod
    def _literal_string(node: ast.AST) -> str | None:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value.lower()
        return None

    @staticmethod
    def _is_false(node: ast.AST) -> bool:
        return isinstance(node, ast.Constant) and node.value is False

    def _is_cert_none(self, node: ast.AST) -> bool:
        return self._resolve(node).lower().endswith("cert_none") or (
            self._literal_string(node) == "cert_none"
        )

    def _is_old_tls_protocol(self, node: ast.AST) -> bool:
        qualified_name = self._resolve(node)
        if (
            qualified_name.rsplit(".", 1)[-1] in OLD_TLS_PROTOCOLS
            and (qualified_name.startswith("ssl.") or ".ssl." in qualified_name)
        ):
            return True
        if (
            (qualified_name.startswith("ssl.") or ".ssl." in qualified_name)
            and any(
                qualified_name.endswith(f".TLSVersion.{name}")
                for name in TLS_VERSION_NAMES
            )
        ):
            return True
        protocol = self._literal_string(node)
        if protocol is None:
            return False
        normalized = protocol.replace(" ", "").replace("_", ".")
        return normalized in {
            "sslv2",
            "sslv3",
            "tlsv1",
            "tlsv1.0",
            "tlsv1.1",
            "tls1.0",
            "tls1.1",
        }

    @staticmethod
    def _sensitive_name(node: ast.AST) -> bool:
        for child in ast.walk(node):
            if isinstance(child, ast.Name):
                value = child.id
            elif isinstance(child, ast.Attribute):
                value = child.attr
            elif isinstance(child, ast.Constant) and isinstance(child.value, str):
                value = child.value
            else:
                continue
            if _contains_sensitive_word(value):
                return True
        return False

    def _check_random_call(self, call: ast.Call, function_name: str) -> None:
        method = function_name.rsplit(".", 1)[-1]
        module = function_name.rsplit(".", 1)[0] if "." in function_name else ""
        if (
            method in INSECURE_RANDOM_METHODS
            and (module == "random" or module.endswith(".random"))
            and self._sensitive_context
        ):
            self._add("insecure_random", call.lineno, "potential")

    def visit_Assign(self, node: ast.Assign) -> None:
        self._check_tls_assignment(node.targets, node.value, node.lineno)
        previous = self._sensitive_context
        self._sensitive_context |= any(self._sensitive_name(target) for target in node.targets)
        self.generic_visit(node)
        self._sensitive_context = previous

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self._check_tls_assignment([node.target], node.value, node.lineno)
        previous = self._sensitive_context
        self._sensitive_context |= self._sensitive_name(node.target)
        self.generic_visit(node)
        self._sensitive_context = previous

    def _check_tls_assignment(
        self,
        targets: list[ast.expr],
        value: ast.expr | None,
        line_number: int,
    ) -> None:
        if value is None:
            return
        for target in targets:
            if isinstance(target, ast.Attribute):
                if target.attr == "verify_mode" and (
                    self._is_cert_none(value)
                    or (isinstance(value, ast.Constant) and value.value == 0)
                ):
                    self._add("tls_verification_disabled", line_number, "confirmed")
                elif target.attr == "check_hostname" and self._is_false(value):
                    self._add("tls_verification_disabled", line_number, "confirmed")
                elif target.attr == "verify" and self._is_false(value):
                    self._add("tls_verification_disabled", line_number, "potential")
                elif target.attr in {
                    "minimum_version",
                    "maximum_version",
                } and self._is_old_tls_protocol(value):
                    self._add("outdated_tls_protocol", line_number, "confirmed")

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        previous = self._sensitive_context
        self._sensitive_context |= _contains_sensitive_word(node.name)
        self.generic_visit(node)
        self._sensitive_context = previous

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Attribute(self, node: ast.Attribute) -> None:
        qualified_name = self._resolve(node)
        if (
            node.attr in OLD_TLS_PROTOCOLS
            and (qualified_name.startswith("ssl.") or ".ssl." in qualified_name)
        ):
            self._add("outdated_tls_protocol", node.lineno, "potential")
        elif node.attr in TLS_VERSION_NAMES and ".TLSVersion." in qualified_name:
            self._add("outdated_tls_protocol", node.lineno, "potential")
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        qualified_name = self._resolve(node)
        if (
            qualified_name.rsplit(".", 1)[-1] in OLD_TLS_PROTOCOLS
            and (qualified_name.startswith("ssl.") or ".ssl." in qualified_name)
        ):
            self._add("outdated_tls_protocol", node.lineno, "potential")

    def visit_Call(self, node: ast.Call) -> None:
        function_name = self._resolve(node.func)
        normalized_name = function_name.lower()

        if normalized_name in {"hashlib.md5", "hashlib.sha1"}:
            algorithm = normalized_name.rsplit(".", 1)[-1]
            self._add(f"weak_hash_{algorithm}", node.lineno, "potential")
        elif normalized_name == "hashlib.new":
            algorithm_argument = node.args[0] if node.args else next(
                (keyword.value for keyword in node.keywords if keyword.arg == "name"),
                None,
            )
            algorithm = (
                self._literal_string(algorithm_argument)
                if algorithm_argument is not None
                else None
            )
            if algorithm in {"md5", "sha1"}:
                self._add(f"weak_hash_{algorithm}", node.lineno, "potential")
        elif (
            ".hash." in normalized_name
            and normalized_name.rsplit(".", 2)[-2:] in (["md5", "new"], ["sha1", "new"])
        ):
            algorithm = normalized_name.rsplit(".", 2)[-2]
            self._add(f"weak_hash_{algorithm}", node.lineno, "potential")

        self._check_deprecated_cipher(normalized_name, node.lineno)
        self._check_random_call(node, function_name)

        if normalized_name.endswith("._create_unverified_context"):
            self._add("tls_verification_disabled", node.lineno, "confirmed")
        if (
            normalized_name.endswith(".sslcontext")
            and node.args
            and self._is_old_tls_protocol(node.args[0])
        ):
            self._add("outdated_tls_protocol", node.lineno, "confirmed")

        call_is_known_http_client = normalized_name.startswith(("requests.", "httpx."))
        call_is_known_ssl_config = normalized_name.startswith("ssl.")
        for keyword in node.keywords:
            if keyword.arg == "verify" and self._is_false(keyword.value):
                self._add(
                    "tls_verification_disabled",
                    node.lineno,
                    "confirmed" if call_is_known_http_client else "potential",
                )
            elif keyword.arg == "cert_reqs" and self._is_cert_none(keyword.value):
                self._add(
                    "tls_verification_disabled",
                    node.lineno,
                    "confirmed" if normalized_name.startswith("urllib3.") else "potential",
                )
            elif keyword.arg == "ssl" and self._is_false(keyword.value):
                self._add("tls_verification_disabled", node.lineno, "potential")
            elif keyword.arg in {"protocol", "ssl_version"} and self._is_old_tls_protocol(
                keyword.value
            ):
                self._add(
                    "outdated_tls_protocol",
                    node.lineno,
                    "confirmed" if call_is_known_ssl_config else "potential",
                )

        previous = self._sensitive_context
        call_context = previous or _contains_sensitive_word(function_name)
        self._sensitive_context = call_context
        self.visit(node.func)
        for argument in node.args:
            self.visit(argument)
        for keyword in node.keywords:
            self._sensitive_context = (
                call_context
                or bool(keyword.arg and _contains_sensitive_word(keyword.arg))
            )
            self.visit(keyword.value)
        self._sensitive_context = previous

    def _check_deprecated_cipher(self, function_name: str, line_number: int) -> None:
        parts = function_name.lower().split(".")
        algorithm = parts[-2] if parts[-1] == "new" and len(parts) > 1 else parts[-1]
        crypto_module = (
            ".cipher." in function_name.lower()
            or ".ciphers.algorithms." in function_name.lower()
            or function_name.lower().startswith("pydes.")
        )
        if not crypto_module:
            return
        if algorithm in {"des", "des3", "tripledes"}:
            self._add("deprecated_cipher_des", line_number, "potential")
        elif algorithm in {"arc4", "rc4"}:
            self._add("deprecated_cipher_rc4", line_number, "potential")


mcp = FastMCP("CryptoGuard Cryptographic Auditor")


def audit_project(project_directory: str) -> AuditResult:
    """Analyze authorized Python files for potentially insecure crypto usage."""
    result: AuditResult = {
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
            filename = path.relative_to(authorized_root).as_posix()
        except ValueError:
            filename = "."
        result["skipped_files"].append({"filename": filename, "reason": reason})

    pending_directories = [scan_directory]
    files_scanned = 0
    limit_reached = False

    while pending_directories and not limit_reached:
        directory = pending_directories.pop()
        try:
            if _is_symlink_or_junction(directory):
                record_skip(directory, "Symbolic links and junctions are not scanned.")
                continue
            directory.resolve(strict=True).relative_to(authorized_root)
            with os.scandir(directory) as entries:
                for entry in entries:
                    path = Path(entry.path)
                    try:
                        if _is_symlink_or_junction(path):
                            record_skip(path, "Symbolic links and junctions are not scanned.")
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            if entry.name.lower() not in SKIP_DIRECTORY_NAMES:
                                pending_directories.append(path)
                            continue
                        if not entry.is_file(follow_symlinks=False) or path.suffix.lower() != ".py":
                            continue
                        if files_scanned >= MAX_FILES_SCANNED:
                            record_skip(path, "Python file scan limit reached.")
                            limit_reached = True
                            break
                        files_scanned += 1

                        if _is_symlink_or_junction(path):
                            record_skip(path, "Symbolic links and junctions are not scanned.")
                            continue
                        resolved_path = path.resolve(strict=True)
                        resolved_path.relative_to(authorized_root)
                        file_stat = resolved_path.stat()
                        if not stat.S_ISREG(file_stat.st_mode):
                            record_skip(path, "Non-regular files are not scanned.")
                            continue
                        if file_stat.st_size > MAX_FILE_SIZE:
                            record_skip(path, f"File exceeds the {MAX_FILE_SIZE}-byte size limit.")
                            continue
                        with resolved_path.open("rb") as source_file:
                            contents = source_file.read(MAX_FILE_SIZE + 1)
                        if len(contents) > MAX_FILE_SIZE or b"\x00" in contents:
                            reason = (
                                f"File exceeds the {MAX_FILE_SIZE}-byte size limit."
                                if len(contents) > MAX_FILE_SIZE
                                else "Binary files are not scanned."
                            )
                            record_skip(path, reason)
                            continue
                        try:
                            source = contents.decode("utf-8-sig")
                            tree = ast.parse(source, filename=path.name)
                        except (UnicodeDecodeError, SyntaxError, RecursionError):
                            record_skip(path, "Python source could not be decoded or parsed.")
                            continue

                        relative_name = resolved_path.relative_to(authorized_root).as_posix()
                        remaining = MAX_FINDINGS - len(result["findings"])
                        visitor = CryptoVisitor(relative_name, remaining)
                        try:
                            result["findings"].extend(visitor.scan(tree))
                        except RecursionError:
                            record_skip(path, "Python syntax tree is too deeply nested to audit.")
                            continue
                        if len(result["findings"]) >= MAX_FINDINGS:
                            record_skip(
                                path,
                                "Finding limit reached; remaining files were not scanned.",
                            )
                            limit_reached = True
                            break
                    except (OSError, RuntimeError, ValueError):
                        record_skip(
                            path,
                            "File is inaccessible or outside the authorized directory.",
                        )
        except (OSError, RuntimeError, ValueError):
            record_skip(directory, "Directory is inaccessible or outside the authorized directory.")

    if result["skipped_files"] or limit_reached:
        result["status"] = "partial"
    return result


@mcp.tool()
def audit_authorized_project(project_directory: str) -> AuditResult:
    """Audit Python files under the explicitly configured project directory."""
    return audit_project(project_directory)


if __name__ == "__main__":
    mcp.run()
