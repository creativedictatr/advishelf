"""Verify release metadata consistency across package, server.json, README, and changelog."""

import importlib.metadata
import json
import re
from pathlib import Path

from mcp_maintainer_tools import __version__

ROOT = Path(__file__).resolve().parent.parent
NAME_RE = re.compile(r"^[a-zA-Z0-9.-]+/[a-zA-Z0-9._-]+$")


def test_server_json_matches_package_and_registry_constraints():
    assert importlib.metadata.version("mcp-maintainer-tools") == __version__
    manifest = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
    assert manifest["$schema"] == (
        "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json"
    )
    assert NAME_RE.match(manifest["name"]), manifest["name"]
    assert 1 <= len(manifest["description"]) <= 100
    assert manifest["version"] == __version__
    assert manifest["repository"]["source"] == "github"
    assert manifest["repository"]["url"] == "https://github.com/No3214/mcp-vulnerability-research"

    packages = manifest["packages"]
    assert len(packages) == 1
    pkg = packages[0]
    assert pkg["registryType"] == "pypi"
    assert pkg["registryBaseUrl"] == "https://pypi.org"
    assert pkg["identifier"] == "mcp-maintainer-tools"
    assert pkg["version"] == __version__
    assert pkg["runtimeHint"] == "uvx"
    assert pkg["transport"] == {"type": "stdio"}


def test_readme_contains_matching_mcp_registry_ownership_marker():
    manifest = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    expected_marker = f"mcp-name: {manifest['name']}"
    assert expected_marker in readme


def test_changelog_security_and_release_workflow_present():
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert f"## {__version__}" in changelog
    assert (ROOT / "SECURITY.md").is_file()
    assert (ROOT / ".github" / "workflows" / "release.yml").is_file()
    assert (ROOT / "docs" / "RELEASE_CHECKLIST.md").is_file()
