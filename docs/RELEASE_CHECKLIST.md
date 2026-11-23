# Release Checklist (v0.2.0 — Owner-Only Publication & Grant Steps)

This checklist records the manual owner-only steps required to publish `mcp-maintainer-tools` (`No3214/mcp-vulnerability-research`) cleanly after automated verification on `release/v0.2.0`.

## 1. Merge Verified Branches (Owner Action)

1. Merge PR #11 (`audit/real-package-validation-20261119`) into `main` after confirming all 9 required checks are green.
2. Rebase or merge `release/v0.2.0` onto `main` once `Checks` (`Required checks`) passes on the PR.

## 2. Configure PyPI Trusted Publishing (One-Time Setup)

1. Confirm `mcp-maintainer-tools` is available on PyPI (checked HTTP 404 on 2026-11-24).
2. On https://pypi.org/manage/account/publishing/, add a **Pending Publisher**:
   - PyPI Project Name: `mcp-maintainer-tools`
   - Owner: `No3214`
   - Repository name: `mcp-vulnerability-research`
   - Workflow name: `release.yml`
   - Environment name: `pypi`
3. In GitHub repo Settings -> Environments, create environment `pypi` with **Required reviewers** set to `No3214` (and deployment branch/tag policy restricted to `v*` tags).

## 3. Tag and Publish `v0.2.0`

```bash
git checkout main
git pull --ff-only
git tag -a v0.2.0 -m "Release v0.2.0"
git push origin v0.2.0
```

1. Approve the `pypi` environment deployment in GitHub Actions if prompted.
2. Confirm `Release to PyPI` succeeds (`build-and-verify` + `publish-pypi`).
3. Verify clean-environment installation directly from PyPI:

```bash
uvx mcp-maintainer-tools==0.2.0 --version
```

4. After `uvx` succeeds from PyPI, open a follow-up PR removing the "(pre-release)" notice from `README.md` and `docs/USAGE.md`.

## 4. Register in Official MCP Registry

1. Install `mcp-publisher` and authenticate with GitHub (`No3214`):

```bash
mcp-publisher login github
mcp-publisher validate
mcp-publisher publish
```

2. Verify `io.github.No3214/mcp-vulnerability-research` resolves in the Official MCP Registry. (If `mcp-publisher` enforces lowercase GitHub namespace on your account, align `server.json` and the `README.md` `mcp-name:` comment before publishing.)

## 5. Open Self-Assigned Technical Debt Issue (`mcp` SDK 2.x Migration)

Empirically verified on 2026-11-24 against `mcp==2.3.0`: `mcp.server.fastmcp` was removed in `mcp 2.x` (renamed to `mcp.server.mcpserver.MCPServer`), causing 11 test-module collection errors. Keep `mcp>=1.30.0,<1.31` for `v0.2.0` and track migration openly:

```bash
gh issue create -R No3214/mcp-vulnerability-research \
  --assignee No3214 \
  --title "Migrate MCP SDK adapters from mcp 1.30.x (FastMCP) to mcp 2.x (MCPServer)" \
  --body "Empirical test against mcp==2.3.0 on 2026-11-24 failed collection with ModuleNotFoundError: mcp.server.fastmcp (renamed to mcp.server.mcpserver.MCPServer). Scope: migrate server.py (_VerbatimArgumentsMetadata, MaintainerMCP, version advertising) and logging_safety.py SDK log filters while preserving all 366+ offline tests and >=95% branch coverage."
```

## 6. Post-Release Maintenance, Adoption & Grant Sequencing

1. Enable **CodeRabbit OSS** (free forever on public repos, no application) across active public repos.
2. Share one factual write-up with reproducible output from a real dependency triage (OSV + NVD + CISA KEV + FIRST EPSS) on r/mcp, Show HN, dev.to, and one Turkish developer community once each — disclose authorship, no spam or star schemes.
3. Submit 2-3 genuine upstream bugfix/doc PRs to active MCP/Codex ecosystem repositories encountered during real use.
4. Apply to **Kilo Code Seed** (https://kilo.ai/oss) once `v0.2.0` is live on PyPI and the Official MCP Registry.
5. Wait 7-14 days post-release to build verifiable release, registry, and triage signals before submitting **OpenAI Codex for Open Source** (https://openai.com/tr-TR/form/codex-for-oss/) and **Cline OSS Grant** (https://cline.bot/oss-grant) with strictly accurate, non-inflated metrics.
