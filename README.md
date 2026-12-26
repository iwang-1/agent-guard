# agent-guard

[![CI](https://github.com/iwang-1/agent-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/iwang-1/agent-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

Security analytics for AI agents and SaaS identities: indirect prompt-injection indicators, agent tool-misuse detection, and a dbt + DuckDB warehouse that ranks over-permissioned OAuth grants and risky non-human identities.

## What's inside

- **Injection indicators (`injection.py`)** - regex rules for override/role-hijack instructions, tool directives, markdown-image exfiltration and hidden text, tagged with OWASP LLM Top 10 (2025) categories (LLM01/LLM02/LLM06); each rule and trace alert also carries its MITRE ATLAS technique (AML.T0051 prompt injection, AML.T0053 agent tool invocation, AML.T0057 data leakage), checked against MITRE's atlas-data.
- **Trace taint analysis (`trace.py`)** - flags an agent's egress tool call (`http_post`, `send_email`, ...) to a destination outside an allowlist; severity is *high* if untrusted content earlier in the trace matched an injection rule, otherwise *medium*.
- **Warehouse (`warehouse/`, dbt-duckdb)** - loads grants, API usage and principals into DuckDB; staging views join a scope-risk seed catalogue (Google/Microsoft/Salesforce scopes); marts: `overpermissioned_grants` (high-risk or uncatalogued scopes never used / idle > 30 days) and `nhi_risk` (non-human identities: ownerless, stale > 90 days, total granted risk). dbt tests include a singular test that fails the build when a scope is missing from the catalogue.

Entry points: `injection.detect(text)`, `trace.analyze(trace, allowed_destinations)` and `load.load(db_path, grants, usage, principals)`, then `dbt build` in `warehouse/` with `GUARD_DB` set to the same database. Ages are measured from the `as_of` date in `dbt_project.yml` (fixed at 2026-12-01), with `stale_days` and `unused_days` as the other variables.

## Run the tests

```sh
python -m venv .venv && .venv/bin/pip install dbt-core dbt-duckdb duckdb pytest && .venv/bin/python -m pytest    # 12 tests incl. a real `dbt build`
```

## Scope and limits
Synthetic data and a hand-written scope catalogue (illustrative risk scores, not vendor-authoritative). Detection is rule-based and easy to evade - it is a triage signal, not a prompt-injection defence. No connection to any real SaaS tenant or live agent framework, no OAuth flows implemented here, no production use.
