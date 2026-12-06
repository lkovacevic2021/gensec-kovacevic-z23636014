"""Tests for the CryptoGuard AI Streamlit dashboard's security boundaries."""

import json
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from streamlit.testing.v1 import AppTest

import app as dashboard


def test_redacts_sensitive_values_and_fields_from_results() -> None:
    result = dashboard.sanitize_result(
        {
            "findings": [
                {
                    "credential_type": "password",
                    "redacted_value": "raw-secret-value",
                    "api_key": "synthetic-api-key",
                    "password": "synthetic-password-field",
                    "access_token": "synthetic-access-token-field",
                    "private_key_pem": "synthetic-private-key",
                    "providerApiTokenValue": "synthetic-provider-token",
                    "recommendation": 'Rotate password = "synthetic-password-value".',
                    "explanation": "Bearer synthetic-access-token",
                    "token_type": "Bearer",
                    "severity": "high",
                    "line_number": 12,
                }
            ]
        }
    )

    encoded = json.dumps(result)
    assert "raw-secret-value" not in encoded
    assert "synthetic-api-key" not in encoded
    assert "synthetic-password-field" not in encoded
    assert "synthetic-access-token-field" not in encoded
    assert "synthetic-private-key" not in encoded
    assert "synthetic-provider-token" not in encoded
    assert "synthetic-password-value" not in encoded
    assert "synthetic-access-token" not in encoded
    finding = result["findings"][0]
    assert not {
        "redacted_value",
        "api_key",
        "password",
        "access_token",
        "private_key_pem",
        "providerApiTokenValue",
    }.intersection(finding)
    assert finding["credential_type"] == "password"
    assert finding["token_type"] == "Bearer"
    assert finding["severity"] == "high"
    assert finding["line_number"] == 12
    assert "[REDACTED]" in encoded


def test_individual_mcp_tool_uses_session_root_without_llm_credentials(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "authorized"
    root.mkdir()
    captured: dict[str, Any] = {}

    class FakeTransport:
        def __init__(self, **kwargs: Any) -> None:
            captured["transport"] = kwargs

    class FakeClient:
        def __init__(self, transport: FakeTransport, *, timeout: int) -> None:
            captured["timeout"] = timeout

        async def __aenter__(self) -> "FakeClient":
            return self

        async def __aexit__(self, *args: object) -> None:
            return None

        async def call_tool(
            self,
            name: str,
            arguments: dict[str, str],
        ) -> SimpleNamespace:
            captured["tool"] = name
            captured["arguments"] = arguments
            return SimpleNamespace(
                is_error=False,
                structured_content={"status": "ok", "findings": []},
            )

    monkeypatch.setattr(dashboard, "StdioTransport", FakeTransport)
    monkeypatch.setattr(dashboard, "Client", FakeClient)
    monkeypatch.setenv("OPENAI_API_KEY", "do-not-pass-to-scanner")

    result = dashboard.run_local_audit("credentials", root)

    assert result == {"status": "ok", "findings": []}
    assert captured["tool"] == "scan_authorized_project"
    assert captured["arguments"] == {"project_directory": "."}
    transport = captured["transport"]
    assert transport["args"] == ["-m", "credential_server"]
    assert transport["env"][dashboard.AUTHORIZED_DIRECTORY_ENV] == str(root)
    assert "OPENAI_API_KEY" not in transport["env"]


def test_dependency_audit_is_skipped_without_osv_consent(tmp_path: Path) -> None:
    root = tmp_path / "authorized"
    root.mkdir()
    calls: list[tuple[str, Path]] = []

    def fake_audit(audit_key: str, authorized_root: Path) -> dict[str, Any]:
        calls.append((audit_key, authorized_root))
        return {"status": "ok", "findings": []}

    results = dashboard.run_selected_audits(
        ["credentials", "dependencies"],
        root,
        osv_consent=False,
        audit_runner=fake_audit,
    )

    assert calls == [("credentials", root)]
    assert results["credentials"]["status"] == "ok"
    assert results["dependencies"]["status"] == "not_run"


def test_comprehensive_assessment_marks_osv_incomplete_and_separates_quantum(
    tmp_path: Path,
) -> None:
    root = tmp_path / "authorized"
    root.mkdir()
    results = dashboard.run_selected_audits(
        list(dashboard.AUDITS),
        root,
        osv_consent=False,
        audit_runner=lambda audit_key, _root: {
            "status": "ok",
            "findings": (
                [
                    {
                        "algorithm": "RSA",
                        "migration_priority": "high",
                        "risk_category": "future_quantum_risk",
                    }
                ]
                if audit_key == "quantum"
                else []
            ),
        },
    )

    metrics = dashboard.summary_metrics(results)

    assert results["dependencies"]["status"] == "not_run"
    assert metrics["quantum_risks"] == 1
    assert metrics["incomplete_audits"] == 1
    assert metrics["current_findings"] == 0


def test_summary_metrics_separate_current_potential_and_quantum_categories() -> None:
    results = {
        "credentials": {"findings": [{"credential_type": "password"}]},
        "cryptography": {
            "findings": [
                {"vulnerability_type": "potential", "confidence": "potential"},
                {"vulnerability_type": "confirmed", "confidence": "confirmed"},
            ]
        },
        "dependencies": {
            "status": "partial",
            "findings": [
                {"status": "vulnerable"},
                {"status": "no_known_findings"},
                {"status": "could_not_evaluate"},
            ],
        },
        "quantum": {
            "findings": [
                {"algorithm": "RSA", "risk_category": "future_quantum_risk"},
                {"algorithm": "ML-KEM", "risk_category": "post_quantum_reference"},
                {"algorithm": "cryptography", "risk_category": "dependency_review"},
            ]
        },
    }

    metrics = dashboard.summary_metrics(results)

    assert metrics == {
        "current_findings": 3,
        "potential_findings": 1,
        "quantum_risks": 1,
        "pqc_references": 1,
        "quantum_dependency_reviews": 1,
        "incomplete_audits": 1,
    }


@pytest.mark.parametrize(
    ("vector", "expected"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Critical"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", "High"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N", "Medium"),
        ("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", "Low"),
    ],
)
def test_cvss_vector_is_normalized_and_preserved_in_finding_details(
    vector: str,
    expected: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    finding = {
        "package_name": "demo",
        "version": "1.0.0",
        "status": "vulnerable",
        "severity": f"CVSS_V3: {vector}",
        "severity_vector": vector,
        "summary": "Synthetic advisory.",
    }
    displayed: list[str] = []
    monkeypatch.setattr(dashboard.st, "expander", lambda *_args, **_kwargs: nullcontext())
    monkeypatch.setattr(dashboard.st, "text", lambda value: displayed.append(str(value)))

    assert dashboard._finding_severity(finding) == expected
    dashboard._render_finding("dependencies", finding)

    assert f"Severity / priority: {expected}" in displayed
    assert f"CVSS vector: {vector}" in displayed


def test_unsupported_cvss_version_keeps_its_vector_in_details() -> None:
    vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"
    finding = {"severity": f"CVSS_V4: {vector}", "severity_vector": vector}

    assert dashboard._finding_severity(finding) == "Unscored CVSS 4.0"
    assert dashboard._finding_cvss_vector(finding) == vector


def test_report_separates_quantum_risks_from_pqc_references() -> None:
    results = {
        "quantum": {
            "status": "ok",
            "findings": [
                {
                    "algorithm": "RSA",
                    "risk_category": "future_quantum_risk",
                    "migration_priority": "high",
                    "explanation": "Future risk only.",
                },
                {
                    "algorithm": "ML-KEM",
                    "risk_category": "post_quantum_reference",
                    "migration_priority": "informational",
                    "explanation": "Reference only.",
                },
            ],
        }
    }

    report = dashboard.build_markdown_report(results)
    risk_section = report.split("## Informational post-quantum algorithm references")[0]
    reference_section = report.split("## Informational post-quantum algorithm references", 1)[1]

    assert "RSA" in risk_section
    assert "ML-KEM" not in risk_section
    assert "ML-KEM" in reference_section


def test_ai_request_requires_consent_scrubs_prompt_and_uses_stdin(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "authorized"
    root.mkdir()
    monkeypatch.setenv("CRYPTOGUARD_MODEL", "local.test-model")
    captured: dict[str, Any] = {}

    def fake_process(command: list[str], **kwargs: Any) -> SimpleNamespace:
        captured["command"] = command
        captured.update(kwargs)
        return SimpleNamespace(
            returncode=0,
            stdout="Result: password=leaked-output-value",
            stderr="",
        )

    results = {
        "credentials": {
            "status": "ok",
            "findings": [
                {
                    "credential_type": "password",
                    "redacted_value": "must-not-send",
                    "api_key": "llm-api-key-value",
                    "password": "llm-password-value",
                    "access_token": "llm-access-token-value",
                    "private_key": "llm-private-key-value",
                    "recommendation": "Rotate password=local-finding-secret.",
                }
            ],
        }
    }

    with pytest.raises(ValueError, match="consent"):
        dashboard.run_ai_request(
            "Review this",
            root,
            llm_consent=False,
            osv_consent=False,
            existing_results=results,
            process_runner=fake_process,
        )
    assert "command" not in captured

    response = dashboard.run_ai_request(
        "Review password=prompt-secret-value",
        root,
        llm_consent=True,
        osv_consent=True,
        existing_results=results,
        process_runner=fake_process,
    )

    assert "leaked-output-value" not in response
    assert "password=[REDACTED]" in response
    assert "prompt-secret-value" not in captured["input"]
    assert "must-not-send" not in captured["input"]
    assert "llm-api-key-value" not in captured["input"]
    assert "llm-password-value" not in captured["input"]
    assert "llm-access-token-value" not in captured["input"]
    assert "llm-private-key-value" not in captured["input"]
    assert '"credential_type": "password"' in captured["input"]
    assert "local-finding-secret" not in captured["input"]
    assert str(root) not in captured["input"]
    assert captured["command"][-2:] == ["--message-stdin", "--allow-osv"]
    assert captured["command"][-3] == "--allow-llm"
    assert captured["env"][dashboard.AUTHORIZED_DIRECTORY_ENV] == str(root)


def test_ai_request_handles_missing_provider_key_and_process_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "authorized"
    root.mkdir()
    monkeypatch.setenv("CRYPTOGUARD_MODEL", "openai.gpt-4.1-mini")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    with pytest.raises(ValueError, match="OPENAI_API_KEY"):
        dashboard.run_ai_request(
            "Review this project",
            root,
            llm_consent=True,
            osv_consent=False,
            existing_results={},
            process_runner=lambda *_args, **_kwargs: pytest.fail(
                "The LLM must not start without its API key."
            ),
        )

    monkeypatch.setenv("CRYPTOGUARD_MODEL", "local.test-model")
    with pytest.raises(RuntimeError, match="fast-agent request failed"):
        dashboard.run_ai_request(
            "Review this project",
            root,
            llm_consent=True,
            osv_consent=False,
            existing_results={},
            process_runner=lambda *_args, **_kwargs: SimpleNamespace(
                returncode=1,
                stdout="",
                stderr="private provider error",
            ),
        )


def test_report_exports_are_redacted_and_do_not_include_project_path(
    tmp_path: Path,
) -> None:
    root = tmp_path / "private-project-path"
    root.mkdir()
    results = {
        "credentials": {
            "status": "ok",
            "findings": [
                {
                    "filename": "settings.py",
                    "line_number": 10,
                    "credential_type": "password",
                    "severity": "high",
                    "redacted_value": "report-secret",
                    "api_key": "report-api-key-value",
                    "password": "report-password-value",
                    "access_token": "report-access-token-value",
                    "private_key": "report-private-key-value",
                    "recommendation": "Rotate password=report-secret.",
                }
            ],
        }
    }

    json_report = dashboard.build_json_report(results)
    markdown_report = dashboard.build_markdown_report(results)

    assert str(root) not in json_report + markdown_report
    assert "report-secret" not in json_report + markdown_report
    for secret in (
        "report-api-key-value",
        "report-password-value",
        "report-access-token-value",
        "report-private-key-value",
    ):
        assert secret not in json_report
    report_finding = json.loads(json_report)["audits"]["credentials"]["findings"][0]
    assert not {
        "api_key",
        "password",
        "access_token",
        "private_key",
        "redacted_value",
    }.intersection(report_finding)
    assert report_finding["credential_type"] == "password"
    assert report_finding["severity"] == "high"
    assert "settings.py:10" in markdown_report
    assert "Current security findings" in markdown_report
    assert "Future quantum migration risks" in markdown_report


def test_streamlit_dashboard_renders_without_authorization_or_llm() -> None:
    app_test = AppTest.from_file(str(Path(dashboard.__file__))).run(timeout=30)

    assert not app_test.exception
    assert any("CryptoGuard AI" in title.value for title in app_test.title)
