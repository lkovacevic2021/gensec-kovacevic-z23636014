# CryptoGuard AI

CryptoGuard AI is a local-first security assessment dashboard for reviewing
credential handling, cryptographic practices, dependency advisories, and
post-quantum migration readiness. It combines bounded local scanners with an
optional fast-agent assistant; individual local audits do not require an LLM or
paid API key.

## Features and architecture

- **Streamlit dashboard (`app.py`)** selects an explicitly authorized local
  project directory, runs individual or comprehensive assessments, presents
  categorized findings and summary metrics, and exports redacted JSON or
  Markdown reports. Future quantum risks, informational post-quantum
  references, and quantum dependency reviews are separate categories. CVSS
  v3.0/v3.1 vectors are shown with readable severity labels while the original
  vectors remain available in finding details.
- **FastMCP servers** implement the scanning and auditing tools. The dashboard
  calls them over local stdio; `agent_client.py` can also connect through
  `fastagent.config.yaml` and let fast-agent select tools for a natural-language
  request.
- **Shared scan boundaries** in `python_source.py` centralize authorized Python
  file traversal and its symlink, junction, and resource-limit checks for
  source auditors.
- **Custom agent skills** guide tool selection, audit interpretation, and
  post-quantum migration recommendations.
- **Read-only, bounded analysis**: scanners do not execute or edit scanned
  files. Credential scanning skips common generated/environment directories,
  binary files, and oversized files, and applies file and finding limits.
  Cryptographic and quantum analysis parse Python source with ASTs.

### MCP servers

| Server | Purpose |
| --- | --- |
| `credential_server.py` | Finds likely hard-coded API keys, passwords, access tokens, and private keys in authorized local files. Results redact credential values and include severity and remediation advice. |
| `crypto_server.py` | Audits authorized Python source for weak hashes, deprecated ciphers, insecure randomness in sensitive contexts, disabled TLS verification, and outdated TLS protocols. Findings distinguish potential from confirmed usage where supported. |
| `quantum_server.py` | Identifies classical public-key algorithms and cryptographic dependency references as migration observations, and recognizes ML-KEM, ML-DSA, and SLH-DSA references. It separates future quantum risk from informational post-quantum references. |
| `vulnerability_server.py` | Reads supported dependency manifests and checks exact, publicly sourced package versions against OSV. It reports vulnerable, no-known-findings, and unevaluated packages separately, and deduplicates alias-equivalent advisories within each package without collapsing distinct advisories. |

### Custom agent skills

- [`skills/security-audit/SKILL.md`](skills/security-audit/SKILL.md) describes
  authorized audit workflows, interpretation, prioritization, and remediation
  guidance.
- [`skills/quantum-migration/SKILL.md`](skills/quantum-migration/SKILL.md)
  explains quantum-readiness findings and migration planning based on NIST FIPS
  203, 204, and 205.

Both skills instruct the agent to treat scanned content and advisory data as
untrusted, retain redactions, and avoid inventing findings or modifying files.

## Requirements and installation

Use Python 3.12 or newer and [uv](https://docs.astral.sh/uv/). From the
repository root:

```powershell
Set-Location final
uv sync
```

`uv sync` installs the project and its development dependencies from
`pyproject.toml` and `uv.lock`. Do not install the intentionally vulnerable
packages listed in `demo_project/requirements.txt`.

## Environment configuration

The dashboard and CLI read a local `final/.env` file when present. The
repository-level `.gitignore` excludes `.env`; keep provider credentials out of
tracked files, source code, and command examples. Set only the variables for
the provider you intend to use:

| Variable | Purpose |
| --- | --- |
| `CRYPTOGUARD_MODEL` | Selects the fast-agent model. Defaults to `openai.gpt-4.1-mini`; `FAST_AGENT_MODEL` is used as a fallback if this is unset. |
| `OPENAI_API_KEY` | API key for an OpenAI model. |
| `ANTHROPIC_API_KEY` | API key for an Anthropic model. |
| `GOOGLE_API_KEY` | API key for a Google model. |
| `OPENROUTER_API_KEY` | API key for an OpenRouter model. |
| `CRYPTOGUARD_LLM_API_KEY` | API key for a configured generic provider. |
| `CRYPTOGUARD_LLM_BASE_URL` | Base URL for a configured generic provider. |

For example, a local `.env` can contain the selected model and the name of its
key variable, with the key value supplied through a protected local environment
or secret manager. Never commit a populated `.env`. No API key is required for
the dashboard's local credential, cryptography, or quantum audits.

When using the CLI directly, pass the authorized directory with
`--authorized-directory` or set `CRYPTOGUARD_AUTHORIZED_DIRECTORY`. The
dashboard instead asks you to select and confirm the directory in its sidebar.

## Run the dashboard

From `final/`:

```powershell
uv run streamlit run app.py
```

Open the local URL printed by Streamlit (normally `http://localhost:8501`).
Select a project directory in the sidebar and confirm that you are authorized
to assess it. Then choose an individual audit or run a comprehensive
assessment. The local scanners run without an LLM.

Dependency checks require checking the dashboard's OSV consent control.
Assistant requests require separate, per-request consent before the prompt and
sanitized audit findings are sent to the configured LLM provider. The optional
interactive fast-agent CLI can be started with:

```powershell
uv run python agent_client.py --authorized-directory "C:\path\to\authorized-project"
```

The CLI asks for authorization and consent interactively. It asks separately
whether public package names and exact versions may be sent to OSV. The
dependency server is not exposed to the agent unless OSV consent is granted.

## Test the demo project

The demo fixtures are in `demo_project/`. In the dashboard, authorize the
`final/demo_project` directory and run the credential, cryptography, and
post-quantum audits. The examples contain only synthetic values and are meant
for static analysis; do not execute `insecure_example.py` or
`secure_example.py`.

To check the pinned demo dependencies, explicitly grant OSV consent and run the
dependency audit. It sends only eligible public package names and exact
versions to OSV. Advisory results can change as OSV data changes. **Do not
install `demo_project/requirements.txt`**: its versions are intentionally
outdated for vulnerability demonstrations.

See [`demo_project/README.md`](demo_project/README.md) for the expected demo
findings.

## Security boundaries and limitations

- Scan only a directory for which you have explicit authorization. The
  scanners enforce the configured root, reject symbolic links and Windows
  junctions that could escape it, and apply resource limits.
- Scans are local and read-only; scanned code is not executed and files are not
  modified. No package is automatically installed or upgraded.
- The OSV integration sends eligible public package names and exact versions
  to the public OSV API only after explicit consent. It does not send source
  code, credentials, or local file paths; private package sources are not
  queried.
- Optional LLM use is separate from local scanning. After per-request consent,
  the configured provider receives the prompt and bounded, sanitized
  structured findings. Do not include secrets in prompts.
- These are bounded static checks, not a penetration test or proof of
  security. Results can be incomplete, context-dependent, or require human
  validation. OSV results reflect advisories known to that service.
- A classical public-key finding describes a future quantum migration risk,
  not evidence that conventional cryptography has already been broken. A
  detected post-quantum algorithm reference does not validate its
  implementation or prove system security.

## Run the test suite

From `final/`:

```powershell
uv run pytest -q
```

OSV integration tests use mocked responses and do not require internet access.
