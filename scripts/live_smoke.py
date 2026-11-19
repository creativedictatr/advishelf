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


def _expect(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def _has_alias(out: dict, alias: str) -> bool:
    return any(alias in row.get("aliases", []) for row in out.get("vulns", []))


def _osv_query():
    out = s.osv_query("lodash", "4.17.20", "npm")
    _expect(out["page_count"] >= 1, "lodash 4.17.20 has no OSV advisories")


def _osv_batch():
    out = s.osv_batch([{"name": "lodash", "version": "4.17.20"}])
    _expect(out["queried"] and len(out["results"]) == 1, "batch result count")
    _expect(out["results"][0]["page_count"] >= 1, "batch found no advisories")


def _osv_requests_affected():
    out = s.osv_query("requests", "2.19.1", "PyPI")
    _expect(_has_alias(out, REQUESTS_CVE), "requests 2.19.1 did not return CVE-2018-18074")


def _osv_urllib3_affected():
    out = s.osv_query("urllib3", "1.24.1", "PyPI")
    _expect(_has_alias(out, URLLIB3_CVE), "urllib3 1.24.1 did not return CVE-2026-44431")


def _osv_requests_fixed():
    out = s.osv_query("requests", "2.20.0", "PyPI")
    _expect(
        not _has_alias(out, REQUESTS_CVE),
        "fixed requests 2.20.0 still returned CVE-2018-18074",
    )


def _osv_urllib3_fixed():
    out = s.osv_query("urllib3", "2.7.0", "PyPI")
    _expect(
        not _has_alias(out, URLLIB3_CVE),
        "fixed urllib3 2.7.0 still returned CVE-2026-44431",
    )
    _expect(
        not _has_alias(out, URLLIB3_CVE_DECOMPRESSION),
        "fixed urllib3 2.7.0 still returned CVE-2026-44432",
    )


def _osv_urllib3_decompression_affected():
    out = s.osv_query("urllib3", "2.6.3", "PyPI")
    _expect(
        _has_alias(out, URLLIB3_CVE_DECOMPRESSION),
        "urllib3 2.6.3 did not return CVE-2026-44432",
    )


def _osv_urllib3_decompression_fixed():
    out = s.osv_query("urllib3", "2.7.0", "PyPI")
    _expect(
        not _has_alias(out, URLLIB3_CVE_DECOMPRESSION),
        "fixed urllib3 2.7.0 still returned CVE-2026-44432",
    )


def _osv_vuln_found():
    out = s.osv_vuln("GHSA-jfh8-c2jp-5v3q")
    _expect(out["found"] is True, "known GHSA not found")


def _osv_vuln_absent():
    try:
        out = s.osv_vuln("GHSA-0000-0000-0000")
    except UpstreamUnavailable:
        raise AssertionError("unknown GHSA reported as an outage, not absence") from None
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
