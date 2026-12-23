# AOGI — AI Orchestration Governance Infrastructure

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Microsoft Standards](https://img.shields.io/badge/Standards-Microsoft_Open_Source-blue.svg)](https://opensource.microsoft.com/)
[![Agent Friendly](https://img.shields.io/badge/Agent--Friendly-AXO-brightgreen.svg)](ai-docs/INDEX.md)
[![Status](https://img.shields.io/badge/Status-Active_Sandbox-orange.svg)](#sandbox)

AOGI is a **policy-as-code sandbox** for researching, building, and red-teaming AI governance controls. It produces upstream contributions to the [Microsoft Agent Governance Toolkit (AGT)](https://github.com/microsoft/agent-governance-toolkit).

**This is not a production system.** It is a research environment. Do not represent it as deployable governance infrastructure.

---

## What's here

| Path | Contents |
|------|----------|
| `policies/` | OPA/Rego governance policies (Rego v1) with unit tests: action gates, jurisdiction checks, text screening |
| `conftest/` | conftest checks on `data/governance.json` |
| `eval/` | Frozen screening eval set, scorer and results |
| `docs/` | Decision records and threat model |
| `data/` | Governance configuration loaded by policies — allowlists, risk classifications, egress patterns |
| `examples/` | Evaluators and red-team tooling wiring policies to AGT and agentrust-trace |
| `tests/` | Policy unit tests and integration tests |
| `toolkit/` | Microsoft AGT (Git submodule — fork of `microsoft/agent-governance-toolkit`) |
| `ai-docs/` | Agent-readable documentation (AXO format) — start at [INDEX.md](ai-docs/INDEX.md) |
| `blueprints/` | Research notes and roadmap |
| `red-team/` | Adversarial red-team scripts and findings, mapped to OWASP Agentic Top 10 |
| `aogi/` | FastAPI governance hub, LangChain middleware, Streamlit dashboard |

---

## Upstream relationship

Research and red-team work happens in AOGI. Scoped, tested changes are contributed upstream as small, clean PRs to Microsoft AGT.

**The folder wall:**
- Files inside `toolkit/` belong to the Microsoft fork → eligible for upstream PRs
- Everything else is AOGI-only and never goes upstream directly

---

## Constraints

These apply to all contributors — human and AI alike.

- 🔒 **Upstream PR authority — maintainer only.** Only Jessica Burnett may open or submit a PR to `microsoft/agent-governance-toolkit`. AI agents must never open, push, or submit upstream PRs under any circumstances.
- 🧱 **Respect the folder wall.** Never move AOGI files into `toolkit/`.
- 🌱 **Upstream branches start fresh off `upstream/main`.** Never PR from the sandbox branch directly.
- 🧩 **One concern per commit, one topic per PR.**
- ✅ **Tests and docs travel with behavior changes.**
- 🔑 **No secrets, no weakened security defaults — ever.**

---

## Getting started

Generate a local API key — never reuse a value from documentation or another deployment:

```bash
cp .env.example .env
echo "HUB_API_KEY=$(openssl rand -hex 32)" >> .env
docker compose up --build
```

For local development without Docker:

```bash
pip install -e .
export HUB_API_KEY=$(openssl rand -hex 32)
./scripts/start_stack.sh
```

The hub (`:8000`), dashboard (`:8501`) and OPA (`:8181`) listen on `127.0.0.1` only,
so other devices on your network can't reach them. To open them on purpose, set
`AOGI_BIND_HOST` (local run) or change the `127.0.0.1:` prefix in
`docker-compose.yml`.

---

## Policy checks

Policies use Rego v1 and need OPA 1.x. CI (`.github/workflows/policy-ci.yml`) runs the same steps:

```bash
opa check --strict policies/ conftest/ data/governance.json
opa fmt --fail --list policies/ conftest/
opa test --coverage --threshold 90 policies/ data/governance.json
regal lint policies/ conftest/
conftest test data/governance.json -p conftest/
python3 eval/score.py --split heldout
python3 eval/score_v2.py --set v2 --split heldout   # documents and tool output
python3 eval/score_v3.py --final                     # registry-record false alarms
```

Screening results and their limits are in [eval/RESULTS.md](eval/RESULTS.md), for
injections hidden in documents and tool output in [eval/RESULTS-v2.md](eval/RESULTS-v2.md),
and for false alarms on registry records in [eval/RESULTS-v3.md](eval/RESULTS-v3.md).

Current screening numbers on held-out data (December 22, 2026): false alarms on clean
documents are 0 of 78 (v2) and 0 of 32 on a fresh registry-record set (v4). Attacks hidden in
documents and tool output are caught 53 of 183 times (29.0%), and injected WHOIS records are
not caught. Text screening is a secondary layer; the action gates are the primary control.
Send retrieved or tool content to `aogi.screen` with `"channel": "document"` or
`"tool_output"` (and an optional `"source"`) so the data-only rules apply. Rule messages describe the check that fired; they are not legal determinations.

---

## Documentation

- [Decision record: Rego v1 rebuild](docs/adr/0001-rego-v1-rebuild.md)
- [Decision record: document and tool-output screening](docs/adr/0002-document-and-tool-output-screening.md)
- [Decision record: registry-record false alarms](docs/adr/0003-whois-false-alarms.md)
- [Threat model](docs/threat-model.md)
- [Agent-Friendly Index](ai-docs/INDEX.md)
- [Test and Audit Guide](tests/README.md)

---

## Agent entry point

AI agents: start at [llms.txt](llms.txt). This repository follows the [AFDocs.dev](https://afdocs.dev/) AXO standard for agent-readable documentation.

<!-- agent-context: aogi-sandbox,policy-as-code,opa,rego,agt,agentrust-trace,owasp-agentic-top-10,eu-ai-act,red-team,governance -->
