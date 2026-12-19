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


def test_unknown_identifier_outage_remains_unavailable(monkeypatch, capsys):
    def unavailable(*args, **kwargs):
        raise UpstreamUnavailable("synthetic provider outage")

    monkeypatch.setattr(live_smoke.s, "osv_vuln", unavailable)
    monkeypatch.setattr(live_smoke, "CHECKS", [("unknown GHSA", live_smoke._osv_vuln_absent)])
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    assert live_smoke.main(["--strict"]) == 1
    assert "UNAVAILABLE" in capsys.readouterr().out
    assert live_smoke.main(["--allow-unavailable"]) == 0


def test_batch_follows_token_only_page_with_same_query(monkeypatch):
    pages = iter(
        [
            {"page_count": 0, "has_more": True, "next_page_token": "next-batch-page"},
            {"page_count": 1, "has_more": False, "next_page_token": None},
        ]
    )
    calls = []

    def query(packages):
        calls.append(packages)
        return {"queried": True, "results": [next(pages)]}

    monkeypatch.setattr(live_smoke.s, "osv_batch", query)
    live_smoke._osv_batch()
    assert calls == [
        [{"name": "lodash", "version": "4.17.20"}],
        [{"name": "lodash", "version": "4.17.20", "page_token": "next-batch-page"}],
    ]


def test_batch_does_not_hide_outage_after_nonempty_first_page(monkeypatch):
    calls = []

    def query(packages):
        calls.append(packages)
        if len(calls) == 1:
            return {
                "queried": True,
                "results": [{"page_count": 1, "has_more": True, "next_page_token": "next"}],
            }
        raise UpstreamUnavailable("synthetic provider outage")

    monkeypatch.setattr(live_smoke.s, "osv_batch", query)
    with pytest.raises(UpstreamUnavailable):
        live_smoke._osv_batch()
    assert len(calls) == 2


def test_batch_pagination_cycle_fails_before_unbounded_requests(monkeypatch):
    calls = []

    def query(packages):
        calls.append(packages)
        return {
            "queried": True,
            "results": [{"page_count": 1, "has_more": True, "next_page_token": "same"}],
        }

    monkeypatch.setattr(live_smoke.s, "osv_batch", query)
    with pytest.raises(live_smoke.s.UpstreamDataError, match="pagination token repeated"):
        live_smoke._osv_batch()
    assert len(calls) == 2


def test_batch_unique_unbounded_tokens_fail_at_limit(monkeypatch):
    calls = []

    def query(packages):
        calls.append(packages)
        return {
            "queried": True,
            "results": [
                {"page_count": 1, "has_more": True, "next_page_token": f"next-{len(calls)}"}
            ],
        }

    monkeypatch.setattr(live_smoke.s, "osv_batch", query)
    with pytest.raises(live_smoke.s.UpstreamDataError, match="page limit"):
        live_smoke._osv_batch()
    assert len(calls) == live_smoke.MAX_OSV_PAGES


def test_has_alias_matches_exact_advisory_alias():
    record = {"vulns": [{"aliases": ["CVE-2018-18074"]}]}
    assert live_smoke._has_alias(record, "CVE-2018-18074")
    assert not live_smoke._has_alias(record, "CVE-2018-1807")


def test_has_alias_accepts_exact_primary_identifier():
    assert live_smoke._has_alias({"vulns": [{"id": "CVE-2018-18074"}]}, "CVE-2018-18074")


def test_has_alias_rejects_string_aliases_instead_of_substring_matching():
    with pytest.raises(live_smoke.s.UpstreamDataError, match="alias"):
        live_smoke._has_alias({"vulns": [{"aliases": "CVE-2018-180740"}]}, "CVE-2018-18074")


def test_fixed_version_cannot_pass_before_all_pages_are_checked(monkeypatch):
    pages = iter(
        [
            {"vulns": [], "has_more": True, "next_page_token": "page-2"},
            {
                "vulns": [{"id": "GHSA-example", "aliases": [live_smoke.REQUESTS_CVE]}],
                "has_more": False,
                "next_page_token": None,
            },
        ]
    )
    calls = []

    def query(name, version, ecosystem, page_token=None):
        calls.append((name, version, ecosystem, page_token))
        return next(pages)

    monkeypatch.setattr(live_smoke.s, "osv_query", query)
    with pytest.raises(AssertionError, match="fixed requests"):
        live_smoke._osv_requests_fixed()
    assert calls == [
        ("requests", "2.20.0", "PyPI", None),
        ("requests", "2.20.0", "PyPI", "page-2"),
    ]


def test_affected_version_follows_token_only_page(monkeypatch):
    pages = iter(
        [
            {"vulns": [], "has_more": True, "next_page_token": "next"},
            {
                "vulns": [{"id": live_smoke.REQUESTS_CVE, "aliases": []}],
                "has_more": False,
                "next_page_token": None,
            },
        ]
    )
    monkeypatch.setattr(live_smoke.s, "osv_query", lambda *a, **k: next(pages))
    live_smoke._osv_requests_affected()


def test_pagination_cycle_fails_instead_of_hanging_or_passing(monkeypatch):
    calls = []

    def query(*args, **kwargs):
        calls.append(kwargs.get("page_token"))
        return {"vulns": [], "has_more": True, "next_page_token": "same"}

    monkeypatch.setattr(live_smoke.s, "osv_query", query)
    with pytest.raises(live_smoke.s.UpstreamDataError, match="pagination"):
        live_smoke._osv_requests_fixed()
    assert len(calls) == 2


@pytest.mark.parametrize(
    "page",
    [
        {"vulns": []},
        {"vulns": [], "has_more": False, "next_page_token": "leftover"},
        {"vulns": [], "has_more": True, "next_page_token": None},
        {"vulns": [], "has_more": "false", "next_page_token": None},
    ],
)
def test_incomplete_pagination_contract_cannot_claim_fixed(monkeypatch, page):
    monkeypatch.setattr(live_smoke.s, "osv_query", lambda *a, **k: page)
    with pytest.raises(live_smoke.s.UpstreamDataError, match="pagination"):
        live_smoke._osv_requests_fixed()


def test_unique_unbounded_page_tokens_fail_at_limit(monkeypatch):
    calls = []

    def query(*args, **kwargs):
        calls.append(None)
        return {"vulns": [], "has_more": True, "next_page_token": f"page-{len(calls)}"}

    monkeypatch.setattr(live_smoke.s, "osv_query", query)
    with pytest.raises(live_smoke.s.UpstreamDataError, match="page limit"):
        live_smoke._osv_requests_fixed()
    assert len(calls) == live_smoke.MAX_OSV_PAGES


def test_fixed_requests_version_must_not_match_selected_cve(monkeypatch):
    monkeypatch.setattr(
        live_smoke.s,
        "osv_query",
        lambda *_args, **_kwargs: {
            "vulns": [{"aliases": []}],
            "has_more": False,
            "next_page_token": None,
        },
    )
    live_smoke._osv_requests_fixed()


def test_fixed_urllib3_version_must_not_match_selected_cve(monkeypatch):
    monkeypatch.setattr(
        live_smoke.s,
        "osv_query",
        lambda *_args, **_kwargs: {
            "vulns": [{"aliases": []}],
            "has_more": False,
            "next_page_token": None,
        },
    )
    live_smoke._osv_urllib3_fixed()


def test_fixed_version_control_fails_if_vulnerability_alias_is_returned(monkeypatch):
    monkeypatch.setattr(
        live_smoke.s,
        "osv_query",
        lambda *_args, **_kwargs: {
            "vulns": [{"aliases": ["CVE-2026-44431"]}],
            "has_more": False,
            "next_page_token": None,
        },
    )
    with pytest.raises(AssertionError, match="fixed urllib3"):
        live_smoke._osv_urllib3_fixed()


def test_urllib3_263_must_match_decompression_cve(monkeypatch):
    monkeypatch.setattr(
        live_smoke.s,
        "osv_query",
        lambda *_args, **_kwargs: {
            "vulns": [{"aliases": ["CVE-2026-44432"]}],
            "has_more": False,
            "next_page_token": None,
        },
    )
    live_smoke._osv_urllib3_decompression_affected()


def test_urllib3_270_must_not_match_decompression_cve(monkeypatch):
    monkeypatch.setattr(
        live_smoke.s,
        "osv_query",
        lambda *_args, **_kwargs: {
            "vulns": [{"aliases": []}],
            "has_more": False,
            "next_page_token": None,
        },
    )
    live_smoke._osv_urllib3_decompression_fixed()


def test_fixed_urllib3_270_rejects_decompression_cve_false_positive(monkeypatch):
    monkeypatch.setattr(
        live_smoke.s,
        "osv_query",
        lambda *_args, **_kwargs: {
            "vulns": [{"aliases": ["CVE-2026-44432"]}],
            "has_more": False,
            "next_page_token": None,
        },
    )
    with pytest.raises(AssertionError, match="CVE-2026-44432"):
        live_smoke._osv_urllib3_fixed()
