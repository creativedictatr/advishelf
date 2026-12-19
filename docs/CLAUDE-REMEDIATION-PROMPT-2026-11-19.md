# Claude Code — MCP Maintainer Tools remediation prompt

Act as a principal security engineer, MCP protocol engineer and independent test auditor.

## Scope and invariants

- Work only on `audit/real-package-validation-20261119`.
- Preserve read-only behavior. No install, write, patch, deploy or remediation tools.
- Keep provider meanings distinct: OSV advisory, NVD record, CISA KEV membership and FIRST EPSS are not interchangeable.
- Never log API keys, complete credential-bearing URLs or provider response bodies.
- Never treat an unavailable provider as “no vulnerabilities”.
- Never claim a live run passed without a timestamped receipt tied to exact code SHA.

## Work plan

1. Verify branch, source SHA and clean checkout. Review the changed live smoke script and workflow.
2. Run the complete test, coverage, Ruff, Bandit, pip-audit and package build suite.
3. Add offline tests for `live_smoke.py` exit behavior: all pass, provider unavailable, data drift, mixed pass/unavailable, and explicit diagnostic `--allow-unavailable`.
4. Add real affected-version and fixed-version controls for npm, PyPI, Cargo and Maven where stable upstream advisory facts exist. Each case must pin ecosystem, exact name, exact version and expected advisory alias.
5. Validate package canonicalization, Unicode/case behavior, aliases, pagination, repeated tokens, malformed JSON, duplicate keys, non-finite numbers, overlong fields and excessive nesting.
6. Test NVD/OSV disagreement, withdrawn advisories, missing fixed versions, duplicate aliases, unknown CVEs, KEV catalog age and EPSS date semantics.
7. Exercise MCP tools through a real stdio client/session. Verify JSON schemas, annotations, structured output, cancellation, worker exhaustion and shutdown.
8. Run strict live provider smoke; preserve UNAVAILABLE and FAIL separately. No secrets or response bodies in receipts.
9. Review dependency provenance, license, pinned versions, supply-chain workflow and package installation on Python 3.11–3.14.
10. Perform independent review and rerun all affected tests.

## Deliverables

- reproducible verification receipt
- provider drift report with timestamps and raw status metadata
- package/advisory fixture matrix with source citations
- threat model update
- remaining NOT_RUN/UNAVAILABLE gates
- draft PR only; no merge or publish

Do not convert this research MCP into a scanner or remediation agent without a separate product decision and security design.
