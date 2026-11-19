"""Offline tests for live-provider smoke exit semantics and package alias matching."""

import pytest

from mcp_maintainer_tools.http import UpstreamUnavailable
from scripts import live_smoke


def _unavailable():
    raise UpstreamUnavailable("synthetic provider outage")


def _failed():
    raise AssertionError("synthetic data drift")


def _passed():
    return None


@pytest.mark.parametrize(
    ("arguments", "checks", "expected"),
    [
        ([], [("provider", _unavailable)], 1),
        (["--strict"], [("provider", _unavailable)], 1),
        (["--allow-unavailable"], [("provider", _unavailable)], 0),
        ([], [("provider", _failed)], 1),
        ([], [("provider", _passed)], 0),
        ([], [("pass", _passed), ("unavailable", _unavailable)], 1),
    ],
)
def test_live_smoke_exit_code_distinguishes_provider_outage(
    monkeypatch, capsys, arguments, checks, expected
):
    monkeypatch.setattr(live_smoke, "CHECKS", checks)
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    assert live_smoke.main(arguments) == expected
    assert "live smoke:" in capsys.readouterr().out


def test_live_smoke_strict_and_allow_unavailable_are_mutually_exclusive(monkeypatch):
    monkeypatch.setattr(live_smoke, "CHECKS", [])
    with pytest.raises(SystemExit) as exc:
        live_smoke.main(["--strict", "--allow-unavailable"])
    assert exc.value.code == 2


def test_has_alias_matches_exact_advisory_alias():
    record = {"vulns": [{"aliases": ["CVE-2018-18074"]}]}
    assert live_smoke._has_alias(record, "CVE-2018-18074")
    assert not live_smoke._has_alias(record, "CVE-2018-1807")


def test_fixed_requests_version_must_not_match_selected_cve(monkeypatch):
    monkeypatch.setattr(
        live_smoke.s,
        "osv_query",
        lambda *_args: {"vulns": [{"aliases": []}]},
    )
    live_smoke._osv_requests_fixed()


def test_fixed_urllib3_version_must_not_match_selected_cve(monkeypatch):
    monkeypatch.setattr(
        live_smoke.s,
        "osv_query",
        lambda *_args: {"vulns": [{"aliases": []}]},
    )
    live_smoke._osv_urllib3_fixed()


def test_fixed_version_control_fails_if_vulnerability_alias_is_returned(monkeypatch):
    monkeypatch.setattr(
        live_smoke.s,
        "osv_query",
        lambda *_args: {"vulns": [{"aliases": ["CVE-2026-44431"]}]},
    )
    with pytest.raises(AssertionError, match="fixed urllib3"):
        live_smoke._osv_urllib3_fixed()


def test_urllib3_263_must_match_decompression_cve(monkeypatch):
    monkeypatch.setattr(
        live_smoke.s,
        "osv_query",
        lambda *_args: {
            "vulns": [{"aliases": ["CVE-2026-44432"]}],
        },
    )
    live_smoke._osv_urllib3_decompression_affected()


def test_urllib3_270_must_not_match_decompression_cve(monkeypatch):
    monkeypatch.setattr(
        live_smoke.s,
        "osv_query",
        lambda *_args: {"vulns": [{"aliases": []}]},
    )
    live_smoke._osv_urllib3_decompression_fixed()


def test_fixed_urllib3_270_rejects_decompression_cve_false_negative(monkeypatch):
    monkeypatch.setattr(
        live_smoke.s,
        "osv_query",
        lambda *_args: {"vulns": [{"aliases": ["CVE-2026-44432"]}]},
    )
    with pytest.raises(AssertionError, match="CVE-2026-44432"):
        live_smoke._osv_urllib3_fixed()
