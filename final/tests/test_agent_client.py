"""Mocked fast-agent client configuration and orchestration tests."""

from pathlib import Path
from typing import Any

import pytest
from fast_agent.config import Settings
from fast_agent.config.loading import load_yaml_mapping

import agent_client


def test_fastagent_configures_all_servers_over_stdio(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    authorized = tmp_path / "authorized"
    authorized.mkdir()
    monkeypatch.setenv("CRYPTOGUARD_PROJECT_ROOT", str(agent_client.PROJECT_ROOT))
    monkeypatch.setenv("CRYPTOGUARD_SKILLS_DIRECTORY", str(agent_client.SKILLS_PATH))
    monkeypatch.setenv("CRYPTOGUARD_PYTHON", "python-test")
    monkeypatch.setenv(agent_client.AUTHORIZED_DIRECTORY_ENV, str(authorized))
    monkeypatch.setenv("CRYPTOGUARD_MODEL", "openai.gpt-4.1-mini")
    monkeypatch.setenv("OPENAI_API_KEY", "synthetic-test-key")

    settings = Settings(**load_yaml_mapping(agent_client.CONFIG_PATH))

    assert set(settings.mcp.servers) == set(agent_client.SERVER_NAMES)
    expected_modules = {
        "credential_server": "credential_server",
        "crypto_server": "crypto_server",
        "quantum_server": "quantum_server",
        "vulnerability_server": "vulnerability_server",
    }
    for server_name, module in expected_modules.items():
        server = settings.mcp.servers[server_name]
        assert server.transport == "stdio"
        assert server.command == "python-test"
        assert server.args == ["-m", module]
        assert server.cwd == str(agent_client.PROJECT_ROOT)
        assert server.env == {
            agent_client.AUTHORIZED_DIRECTORY_ENV: str(authorized)
        }
    assert settings.skills.directories == [str(agent_client.SKILLS_PATH)]


class MockFastAgent:
    """Capture agent registration without starting MCP processes or an LLM."""

    def __init__(self) -> None:
        self.options: dict[str, Any] | None = None
        self.registered_function: Any = None

    def agent(self, **options: Any):
        self.options = options

        def register(function):
            self.registered_function = function
            return function

        return register


@pytest.mark.parametrize(
    ("osv_consent", "expected_servers"),
    [
        (
            False,
            ["credential_server", "crypto_server", "quantum_server"],
        ),
        (
            True,
            [
                "credential_server",
                "crypto_server",
                "quantum_server",
                "vulnerability_server",
            ],
        ),
    ],
)
def test_agent_orchestration_exposes_only_consented_tools(
    osv_consent: bool,
    expected_servers: list[str],
) -> None:
    client = MockFastAgent()

    agent_client.register_agent(client, osv_consent=osv_consent)

    assert client.options is not None
    assert client.options["servers"] == expected_servers
    assert client.options["default"] is True
    assert "untrusted" in client.options["instruction"]
    assert "future quantum risks" in client.options["instruction"]
    assert client.registered_function is not None


def test_missing_provider_key_has_actionable_error() -> None:
    hint = agent_client.missing_provider_key(
        "anthropic.claude-example",
        {},
    )

    assert hint == "Set one of ANTHROPIC_API_KEY for model provider 'anthropic'."
    assert agent_client.missing_provider_key(
        "openai.gpt-4.1-mini",
        {"OPENAI_API_KEY": "synthetic-test-key"},
    ) is None


def test_one_shot_cli_requires_consent_before_reading_stdin(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    authorized = tmp_path / "authorized"
    authorized.mkdir()

    class UnreadableStdin:
        def read(self) -> str:
            pytest.fail("The client must reject missing consent before reading stdin.")

    monkeypatch.setattr(agent_client, "load_dotenv", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(agent_client.sys, "stdin", UnreadableStdin())

    base_arguments = ["--authorized-directory", str(authorized), "--message-stdin"]
    assert agent_client.main(base_arguments) == 2
    assert agent_client.main(base_arguments + ["--allow-llm"]) == 2


def test_authorized_directory_must_exist_and_be_a_directory(tmp_path: Path) -> None:
    authorized = tmp_path / "project"
    authorized.mkdir()

    assert agent_client.authorized_directory(str(authorized)) == authorized.resolve()
    with pytest.raises(ValueError, match="invalid or inaccessible"):
        agent_client.authorized_directory(str(tmp_path / "missing"))
    not_a_directory = tmp_path / "file.txt"
    not_a_directory.write_text("test", encoding="utf-8")
    with pytest.raises(ValueError, match="must be a directory"):
        agent_client.authorized_directory(str(not_a_directory))
