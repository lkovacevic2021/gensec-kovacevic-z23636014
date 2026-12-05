"""Local post-quantum readiness auditor exposed as a FastMCP tool."""

from __future__ import annotations

import ast
import re
from typing import TypedDict

from fastmcp import FastMCP

from credential_server import (
    AUTHORIZED_DIRECTORY_ENV,
    MAX_FILE_SIZE,
    MAX_FILES_SCANNED,
    MAX_FINDINGS,
)
from python_source import import_aliases, iter_authorized_python_sources, resolve_imported_name

SCOPE_NOTE = (
    "Classical public-key findings describe future quantum migration risks, not evidence "
    "that conventional cryptography has already been broken. Recognizing a post-quantum "
    "algorithm does not validate its implementation, parameters, or overall security."
)
CRYPTO_DEPENDENCIES = {
    "crypto": "PyCryptodome",
    "cryptodome": "PyCryptodomeX",
    "cryptography": "cryptography",
    "ecdsa": "ecdsa",
    "nacl": "PyNaCl",
    "openssl": "pyOpenSSL",
    "paramiko": "Paramiko",
    "rsa": "rsa",
}
PQC_DEPENDENCIES = {
    "liboqs": "liboqs",
    "oqs": "liboqs",
    "pqcrypto": "pqcrypto",
}
CLASSICAL_GUIDANCE = {
    "RSA": (
        "high",
        "RSA key establishment and signatures are vulnerable to sufficiently capable "
        "future quantum attacks; this is a migration risk, not evidence of a current break. "
        "Prioritize long-lived confidential data.",
        "For key establishment, plan a transition to NIST FIPS 203 ML-KEM, potentially "
        "using a hybrid exchange. For signatures, evaluate FIPS 204 ML-DSA or FIPS 205 SLH-DSA.",
    ),
    "ECC": (
        "high",
        "Elliptic-curve public-key operations are at risk from sufficiently capable future "
        "quantum attacks; this is not evidence that they are currently broken.",
        "Use FIPS 203 ML-KEM for key establishment or FIPS 204 ML-DSA / FIPS 205 SLH-DSA "
        "for signatures, according to the operation.",
    ),
    "ECDH": (
        "high",
        "ECDH key establishment is a future quantum migration risk, especially for data "
        "that must remain confidential long-term; it is not currently broken by quantum "
        "computers.",
        "Plan a transition to NIST FIPS 203 ML-KEM; consider a hybrid key exchange during "
        "migration.",
    ),
    "Diffie-Hellman": (
        "high",
        "Traditional finite-field Diffie-Hellman is a future quantum migration risk, not "
        "evidence of an existing break.",
        "Plan a transition to NIST FIPS 203 ML-KEM; consider a hybrid key exchange during "
        "migration.",
    ),
    "ECDSA": (
        "medium",
        "ECDSA signatures are at risk from future quantum attacks; this finding does not "
        "mean signatures are currently forgeable.",
        "Evaluate NIST FIPS 204 ML-DSA or the hash-based FIPS 205 SLH-DSA for signatures.",
    ),
    "DSA": (
        "medium",
        "DSA signatures are at risk from future quantum attacks; this finding does not "
        "mean signatures are currently forgeable.",
        "Evaluate NIST FIPS 204 ML-DSA or the hash-based FIPS 205 SLH-DSA for signatures.",
    ),
}
PQC_GUIDANCE = {
    "ML-KEM": (
        "FIPS 203",
        "Recognized ML-KEM reference. This indicates possible post-quantum use, but does "
        "not validate conformance, parameter selection, implementation, or system security.",
        "Use a maintained implementation conforming to NIST FIPS 203; verify parameter "
        "selection, protocol integration, key lifecycle, and any hybrid transition.",
    ),
    "ML-DSA": (
        "FIPS 204",
        "Recognized ML-DSA reference. Its presence does not validate conformance, parameter "
        "selection, implementation, or system security.",
        "Use a maintained implementation conforming to NIST FIPS 204 and review parameter "
        "selection, signing workflow, and key lifecycle.",
    ),
    "SLH-DSA": (
        "FIPS 205",
        "Recognized SLH-DSA reference. Its presence does not validate conformance, parameter "
        "selection, implementation, or system security.",
        "Use a maintained implementation conforming to NIST FIPS 205 and review parameter "
        "selection, signature sizes, signing workflow, and key lifecycle.",
    ),
}


class Finding(TypedDict):
    """A quantum-readiness observation and its migration guidance."""

    filename: str
    line_number: int
    algorithm: str
    migration_priority: str
    risk_category: str
    explanation: str
    recommended_alternative: str


class AuditResult(TypedDict):
    """Structured result returned by the MCP audit tool."""

    status: str
    findings: list[Finding]
    skipped_files: list[dict[str, str]]
    error: str
    scope_note: str


def _normalized_name(value: str) -> str:
    """Normalize identifiers and configured algorithm strings."""
    return re.sub(r"[^a-z0-9]", "", value.lower())


def _classical_algorithms(qualified_name: str) -> set[str]:
    """Identify classical public-key algorithms from imported names or API paths."""
    lowered = qualified_name.lower()
    compact = _normalized_name(qualified_name)
    if "mldsa" in compact or "slhdsa" in compact:
        return set()
    parts = re.split(r"[^a-z0-9]+", lowered)
    part_set = set(parts)
    found: set[str] = set()

    if "ecdsa" in compact:
        found.add("ECDSA")
    elif "dsa" in part_set or compact.endswith("dsa"):
        found.add("DSA")

    if "ecdh" in compact:
        found.add("ECDH")
    elif "diffiehellman" in compact or "dh" in part_set or "dhparameter" in compact:
        found.add("Diffie-Hellman")

    if (
        "rsa" in part_set
        or any(compact.endswith(marker) for marker in ("rsaprivatekey", "rsapublickey"))
    ):
        found.add("RSA")
    elif (
        "ecc" in part_set
        or "ellipticcurve" in compact
        or any(part.startswith("secp") for part in part_set)
        or (
            "ec" in part_set
            and ("asymmetric" in part_set or "publickey" in part_set)
            and parts[-1] not in {"ec", "ecdsa", "ecdh"}
        )
    ):
        found.add("ECC")
    return found


def _post_quantum_algorithm(value: str) -> str | None:
    """Map standardized PQ algorithm names and common spellings to canonical names."""
    normalized = _normalized_name(value)
    if "mlkem" in normalized or "fips203" in normalized:
        return "ML-KEM"
    if "mldsa" in normalized or "fips204" in normalized:
        return "ML-DSA"
    if "slhdsa" in normalized or "fips205" in normalized:
        return "SLH-DSA"
    return None


class QuantumVisitor(ast.NodeVisitor):
    """Find public-key algorithm and PQC references without executing source."""

    def __init__(self, filename: str, max_findings: int) -> None:
        self.filename = filename
        self.max_findings = max_findings
        self.findings: list[Finding] = []
        self._seen: set[tuple[str, str]] = set()
        self._module_aliases: dict[str, str] = {}
        self._symbol_aliases: dict[str, str] = {}

    def scan(self, tree: ast.AST) -> list[Finding]:
        """Resolve aliases before visiting algorithm references."""
        self._module_aliases, self._symbol_aliases = import_aliases(tree)
        self.visit(tree)
        return self.findings

    def visit(self, node: ast.AST) -> None:
        if len(self.findings) < self.max_findings:
            super().visit(node)

    def _resolve(self, node: ast.AST) -> str:
        return resolve_imported_name(node, self._module_aliases, self._symbol_aliases)

    def _add_classical(self, algorithm: str, line_number: int) -> None:
        key = (algorithm, "future_quantum_risk")
        if key in self._seen or len(self.findings) >= self.max_findings:
            return
        priority, explanation, alternative = CLASSICAL_GUIDANCE[algorithm]
        self._seen.add(key)
        self.findings.append(
            {
                "filename": self.filename,
                "line_number": line_number,
                "algorithm": algorithm,
                "migration_priority": priority,
                "risk_category": "future_quantum_risk",
                "explanation": explanation,
                "recommended_alternative": alternative,
            }
        )

    def _add_pqc(self, algorithm: str, line_number: int) -> None:
        key = (algorithm, "post_quantum_reference")
        if key in self._seen or len(self.findings) >= self.max_findings:
            return
        standard, explanation, alternative = PQC_GUIDANCE[algorithm]
        self._seen.add(key)
        self.findings.append(
            {
                "filename": self.filename,
                "line_number": line_number,
                "algorithm": algorithm,
                "migration_priority": "informational",
                "risk_category": "post_quantum_reference",
                "explanation": f"{explanation} Standard: {standard}.",
                "recommended_alternative": alternative,
            }
        )

    def _add_dependency(
        self,
        dependency: str,
        line_number: int,
        post_quantum: bool = False,
    ) -> None:
        category = "post_quantum_reference" if post_quantum else "dependency_review"
        key = (dependency, category)
        if key in self._seen or len(self.findings) >= self.max_findings:
            return
        if post_quantum:
            explanation = (
                "A post-quantum cryptography dependency is imported, but this does not prove "
                "which algorithms are used or that the system is secure."
            )
            alternative = (
                "Verify the selected algorithms and implementation against the applicable "
                "NIST standard, then review parameters, protocol integration, and key handling."
            )
            priority = "informational"
        else:
            explanation = (
                "This cryptographic dependency may expose classical public-key algorithms. "
                "Its import alone does not prove that a quantum-vulnerable API is used."
            )
            alternative = (
                "Inventory the dependency's public-key APIs and documented PQC support; "
                "plan migration to FIPS 203, 204, or 205 as appropriate."
            )
            priority = "medium"
        self._seen.add(key)
        self.findings.append(
            {
                "filename": self.filename,
                "line_number": line_number,
                "algorithm": f"{dependency} dependency",
                "migration_priority": priority,
                "risk_category": category,
                "explanation": explanation,
                "recommended_alternative": alternative,
            }
        )

    def _inspect_reference(self, value: str, line_number: int) -> None:
        for algorithm in _classical_algorithms(value):
            self._add_classical(algorithm, line_number)
        self._inspect_pq_reference(value, line_number)

    def _inspect_pq_reference(self, value: str, line_number: int) -> None:
        pq_algorithm = _post_quantum_algorithm(value)
        if pq_algorithm:
            self._add_pqc(pq_algorithm, line_number)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            root = alias.name.split(".", 1)[0].lower()
            dependency = CRYPTO_DEPENDENCIES.get(root)
            pq_dependency = PQC_DEPENDENCIES.get(root)
            if dependency:
                self._add_dependency(dependency, node.lineno)
            if pq_dependency:
                self._add_dependency(pq_dependency, node.lineno, post_quantum=True)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = node.module or ""
        root = module.split(".", 1)[0].lower()
        dependency = CRYPTO_DEPENDENCIES.get(root)
        pq_dependency = PQC_DEPENDENCIES.get(root)
        if dependency:
            self._add_dependency(dependency, node.lineno)
        if pq_dependency:
            self._add_dependency(pq_dependency, node.lineno, post_quantum=True)
        self._inspect_pq_reference(module, node.lineno)
        for alias in node.names:
            self._inspect_pq_reference(alias.name, node.lineno)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        self._inspect_reference(self._resolve(node), node.lineno)
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        self._inspect_reference(self._resolve(node), node.lineno)

    def visit_Constant(self, node: ast.Constant) -> None:
        if isinstance(node.value, str):
            self._inspect_pq_reference(node.value, node.lineno)


mcp = FastMCP("CryptoGuard Post-Quantum Readiness Auditor")


def audit_quantum_readiness(project_directory: str) -> AuditResult:
    """Audit authorized Python files for quantum migration risks and PQC references."""
    result: AuditResult = {
        "status": "ok",
        "findings": [],
        "skipped_files": [],
        "error": "",
        "scope_note": SCOPE_NOTE,
    }

    sources = iter_authorized_python_sources(
        project_directory,
        result["skipped_files"],
        max_files=MAX_FILES_SCANNED,
        max_file_size=MAX_FILE_SIZE,
    )
    try:
        for filename, tree in sources:
            visitor = QuantumVisitor(filename, MAX_FINDINGS - len(result["findings"]))
            try:
                result["findings"].extend(visitor.scan(tree))
            except RecursionError:
                result["skipped_files"].append(
                    {
                        "filename": filename,
                        "reason": "Python syntax tree is too deeply nested to audit.",
                    }
                )
                continue
            if len(result["findings"]) >= MAX_FINDINGS:
                result["skipped_files"].append(
                    {
                        "filename": filename,
                        "reason": "Finding limit reached; remaining files were not scanned.",
                    }
                )
                sources.close()
                break
    except ValueError as exc:
        result["status"] = "error"
        result["error"] = str(exc)
        return result

    if result["skipped_files"]:
        result["status"] = "partial"
    return result


@mcp.tool()
def audit_authorized_project(project_directory: str) -> AuditResult:
    """Audit Python files under the explicitly configured project directory."""
    return audit_quantum_readiness(project_directory)


if __name__ == "__main__":
    mcp.run()
