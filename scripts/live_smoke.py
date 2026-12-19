"""Call every tool against real providers using fixed public package/CVE identifiers.

Offline tests stay deterministic. This opt-in script detects provider drift and
validates real package-version scenarios. It prints no provider response bodies.

Exit 0: every check passed.
Exit 1: any provider is unavailable, a contract/data check fails, or an identifier
is no longer represented as expected. Use --allow-unavailable only for a
non-gating diagnostic run; scheduled CI uses --strict.
"""

import argparse
import os
import sys
import time

from mcp_maintainer_tools import server as s
from mcp_maintainer_tools.http import UpstreamError, UpstreamUnavailable

LOG4SHELL = "CVE-2021-44228"
REQUESTS_CVE = "CVE-2018-18074"
URLLIB3_CVE = "CVE-2026-44431"
URLLIB3_CVE_DECOMPRESSION = "CVE-2026-44432"
MAX_OSV_PAGES = 10


def _expect(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def _has_alias(out: dict, alias: str) -> bool:
    matched = False
    for row in out["vulns"]:
        aliases = row.get("aliases", [])
        if not isinstance(aliases, list) or not all(isinstance(value, str) for value in aliases):
            raise s.UpstreamDataError("OSV returned an invalid advisory alias list")
        matched |= row.get("id") == alias or alias in aliases
    return matched


def _osv_pages(fetch_page):
    """Yield bounded query or batch pages; exhaust them before drawing a verdict.

    OSV may return a token-only page when its query budget expires. An empty
    first page therefore says nothing about later pages. Tokens remain opaque.
    """
    token = None
    seen_tokens = set()
    for _ in range(MAX_OSV_PAGES):
        out = fetch_page(token)
        has_more = out.get("has_more")
        next_token = out.get("next_page_token")
        if (
            type(has_more) is not bool
            or (has_more and (not isinstance(next_token, str) or not next_token))
            or (not has_more and next_token is not None)
        ):
            raise s.UpstreamDataError("OSV returned an inconsistent pagination contract")
        if has_more:
            if next_token in seen_tokens:
                raise s.UpstreamDataError("OSV pagination token repeated")
            seen_tokens.add(next_token)
        yield out
        if not has_more:
            return
        token = next_token
    raise s.UpstreamDataError("OSV pagination exceeded the live-smoke page limit")


def _osv_query_all(name: str, version: str, ecosystem: str) -> dict:
    vulns = []
    for out in _osv_pages(lambda token: s.osv_query(name, version, ecosystem, page_token=token)):
        rows = out.get("vulns")
        if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
            raise s.UpstreamDataError("OSV returned an invalid advisory list")
        vulns.extend(rows)
    return {"vulns": vulns, "page_count": len(vulns)}


def _osv_query():
    out = _osv_query_all("lodash", "4.17.20", "npm")
    _expect(out["page_count"] >= 1, "lodash 4.17.20 has no OSV advisories")


def _osv_batch():
    def fetch_page(token):
        query = {"name": "lodash", "version": "4.17.20"}
        if token is not None:
            query["page_token"] = token
        out = s.osv_batch([query])
        _expect(out["queried"] and len(out["results"]) == 1, "batch result count")
        return out["results"][0]

    count = sum(page["page_count"] for page in _osv_pages(fetch_page))
    _expect(count >= 1, "batch found no advisories")


def _osv_requests_affected():
    out = _osv_query_all("requests", "2.19.1", "PyPI")
    _expect(_has_alias(out, REQUESTS_CVE), "requests 2.19.1 did not return CVE-2018-18074")


def _osv_urllib3_affected():
    out = _osv_query_all("urllib3", "1.24.1", "PyPI")
    _expect(_has_alias(out, URLLIB3_CVE), "urllib3 1.24.1 did not return CVE-2026-44431")


def _osv_requests_fixed():
    out = _osv_query_all("requests", "2.20.0", "PyPI")
    _expect(
        not _has_alias(out, REQUESTS_CVE),
        "fixed requests 2.20.0 still returned CVE-2018-18074",
    )


def _osv_urllib3_fixed():
    out = _osv_query_all("urllib3", "2.7.0", "PyPI")
    _expect(
        not _has_alias(out, URLLIB3_CVE),
        "fixed urllib3 2.7.0 still returned CVE-2026-44431",
    )
    _expect(
        not _has_alias(out, URLLIB3_CVE_DECOMPRESSION),
        "fixed urllib3 2.7.0 still returned CVE-2026-44432",
    )


def _osv_urllib3_decompression_affected():
    out = _osv_query_all("urllib3", "2.6.3", "PyPI")
    _expect(
        _has_alias(out, URLLIB3_CVE_DECOMPRESSION),
        "urllib3 2.6.3 did not return CVE-2026-44432",
    )


def _osv_urllib3_decompression_fixed():
    out = _osv_query_all("urllib3", "2.7.0", "PyPI")
    _expect(
        not _has_alias(out, URLLIB3_CVE_DECOMPRESSION),
        "fixed urllib3 2.7.0 still returned CVE-2026-44432",
    )


def _osv_vuln_found():
    out = s.osv_vuln("GHSA-jfh8-c2jp-5v3q")
    _expect(out["found"] is True, "known GHSA not found")


def _osv_vuln_absent():
    out = s.osv_vuln("GHSA-0000-0000-0000")
    _expect(out["found"] is False, "unknown GHSA not reported as absent")


def _nvd():
    out = s.nvd_cve(LOG4SHELL)
    _expect(out["found"] is True, "Log4Shell not found in NVD")


def _kev():
    out = s.kev_check([LOG4SHELL])
    _expect(LOG4SHELL in out["hits"], "Log4Shell not in KEV catalog")


def _epss():
    out = s.epss([LOG4SHELL])
    _expect(out["page_count"] == 1, "EPSS returned no score for Log4Shell")


def _deps(name: str, system: str, canonical: str):
    def check():
        out = s.depsdev_package(name, system)
        _expect(out["package_key"]["name"] == canonical, f"{system} canonical name drifted")

    return check


CHECKS = [
    ("osv_query lodash 4.17.20 (npm)", _osv_query),
    ("osv_batch lodash 4.17.20 (npm)", _osv_batch),
    ("osv_query requests 2.19.1 (PyPI, CVE-2018-18074)", _osv_requests_affected),
    ("osv_query urllib3 1.24.1 (PyPI, CVE-2026-44431)", _osv_urllib3_affected),
    ("osv_query requests 2.20.0 fixed-version control", _osv_requests_fixed),
    ("osv_query urllib3 2.7.0 fixed-version control", _osv_urllib3_fixed),
    ("osv_query urllib3 2.6.3 (PyPI, CVE-2026-44432)", _osv_urllib3_decompression_affected),
    ("osv_query urllib3 2.7.0 CVE-2026-44432 fixed control", _osv_urllib3_decompression_fixed),
    ("osv_vuln known GHSA", _osv_vuln_found),
    ("osv_vuln unknown GHSA", _osv_vuln_absent),
    ("nvd_cve Log4Shell", _nvd),
    ("kev_check Log4Shell", _kev),
    ("epss Log4Shell", _epss),
    ("depsdev npm @types/node", _deps("@types/node", "npm", "@types/node")),
    ("depsdev pypi Jinja2", _deps("Jinja2", "pypi", "jinja2")),
    ("depsdev cargo proc_macro2", _deps("proc_macro2", "cargo", "proc-macro2")),
    ("depsdev cargo Serde", _deps("Serde", "cargo", "serde")),
]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--strict",
        action="store_true",
        help="treat any provider outage as a failed live-drift run (recommended for scheduled CI)",
    )
    parser.add_argument(
        "--allow-unavailable",
        action="store_true",
        help="diagnostic only: return success when one or more providers are unavailable",
    )
    args = parser.parse_args(argv)
    if args.strict and args.allow_unavailable:
        parser.error("--strict and --allow-unavailable are mutually exclusive")

    rows = []
    for label, check in CHECKS:
        started = time.monotonic()
        try:
            check()
            status, detail = "PASS", ""
        except UpstreamUnavailable as exc:
            status, detail = "UNAVAILABLE", str(exc)
        except (
            AssertionError,
            KeyError,
            TypeError,
            UpstreamError,
            s.UpstreamDataError,
            ValueError,
        ) as exc:
            status, detail = "FAIL", f"{type(exc).__name__}: {exc}"
        rows.append((label, status, round(time.monotonic() - started, 2), detail))
        print(f"{status:<11} {label} ({rows[-1][2]} s) {detail}", flush=True)

    failed = [row for row in rows if row[1] == "FAIL"]
    unavailable = [row for row in rows if row[1] == "UNAVAILABLE"]
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as handle:
            handle.write("| Check | Status | Seconds | Detail |\n|---|---|---:|---|\n")
            for label, status, seconds, detail in rows:
                handle.write(f"| {label} | {status} | {seconds} | {detail} |\n")
    print(
        f"live smoke: {len(rows) - len(failed) - len(unavailable)} pass, "
        f"{len(failed)} fail, {len(unavailable)} unavailable"
    )
    return 1 if failed or (unavailable and (args.strict or not args.allow_unavailable)) else 0


if __name__ == "__main__":
    sys.exit(main())
