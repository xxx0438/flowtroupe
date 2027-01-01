# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Community, CLA, and repository-governance files for v0.10.0."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CLA_SHA = "ca4a40a7d1004f18d9960b404b97e5f30a505a08"
SIGN_PHRASE = "I have read the CLA Document and I hereby sign the CLA"
DISCLAIMER = "Not legal advice; have counsel review before relying on it."


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def test_cla_documents_keep_copyright_and_grant_relicense() -> None:
    for rel in ("docs/legal/ICLA.md", "docs/legal/CCLA.md"):
        text = _read(rel)
        assert DISCLAIMER in text
        assert "You keep copyright" in text or "keeps copyright" in text
        assert "Yizhi Liu" in text
        assert "perpetual, worldwide" in text
        assert "royalty-free, irrevocable" in text
        assert "sublicense" in text
        assert "relicense" in text
        assert "proprietary or commercial" in text
        assert "original creation" in text
        assert "patent license" in text
        assert "MachineryAEO" not in text


def test_contributing_documents_setup_tests_pr_order_and_cla() -> None:
    text = _read("CONTRIBUTING.md")
    assert "pip install -e" in text
    assert "pytest -W error" in text
    assert "docs/legal/ICLA.md" in text
    assert "docs/legal/CCLA.md" in text
    assert SIGN_PHRASE in text
    assert "code **and** the matching documentation" in text
    assert "Open the pull request" in text
    assert "never checks out or runs pull-request code" in text
    assert "cla-signatures" in text
    assert "pull_request_target" in text


def test_security_and_code_of_conduct() -> None:
    security = _read("SECURITY.md")
    assert "0.10.x" in security
    assert "Private Vulnerability Reporting" in security
    assert "liuyizhi774@gmail.com" in security
    assert "3 business days" in security
    coc = _read("CODE_OF_CONDUCT.md")
    assert "Contributor Covenant" in coc
    assert "version 2.1" in coc
    assert "liuyizhi774@gmail.com" in coc
    assert "[INSERT CONTACT METHOD]" not in coc


def test_github_templates_codeowners_and_dependabot() -> None:
    bug = _read(".github/ISSUE_TEMPLATE/bug_report.md")
    feature = _read(".github/ISSUE_TEMPLATE/feature_request.md")
    config = _read(".github/ISSUE_TEMPLATE/config.yml")
    pr = _read(".github/PULL_REQUEST_TEMPLATE.md")
    owners = _read(".github/CODEOWNERS")
    dep = _read(".github/dependabot.yml")
    assert "SECURITY.md" in bug
    assert "Feature request" in feature
    assert "SECURITY.md" in config
    assert "blank_issues_enabled: false" in config
    assert "CLA" in pr
    assert "CHANGELOG" in pr
    assert "pytest -W error" in pr
    assert "@xxx0438" in owners
    assert "package-ecosystem: pip" in dep
    assert "package-ecosystem: github-actions" in dep


def test_cla_workflow_is_pinned_and_does_not_run_pr_code() -> None:
    text = _read(".github/workflows/cla.yml")
    assert "pull_request:" in text
    assert "pull_request_target:" not in text
    assert "issue_comment:" in text
    assert f"contributor-assistant/github-action@{CLA_SHA}" in text
    assert "actions/checkout" not in text
    assert "github.event.pull_request.head" not in text
    assert "github.event.pull_request.head.sha" not in text
    assert "contents: write" in text
    assert "pull-requests: write" in text
    assert "statuses: write" in text
    assert "branch: \"cla-signatures\"" in text
    assert "Ensure unprotected cla-signatures branch" in text
    assert "refs/heads/cla-signatures" in text
    assert "contents/signatures/cla.json" in text
    assert "xxx0438" in text
    assert "dependabot[bot]" in text
    assert "github-actions[bot]" in text
    assert "cursor[bot]" in text
    assert "secrets.GITHUB_TOKEN" in text
    assert "PERSONAL_ACCESS_TOKEN" not in text


def test_readme_links_community_files_in_english_and_chinese() -> None:
    readme = _read("README.md")
    assert "mcp-name: io.github.xxx0438/flowtroupe" in readme
    for needle in (
        "CONTRIBUTING.md",
        "SECURITY.md",
        "CODE_OF_CONDUCT.md",
        "docs/legal/ICLA.md",
        "docs/legal/CCLA.md",
    ):
        assert needle in readme
    zh = readme.split("中文说明", 1)[1]
    assert "CONTRIBUTING.md" in zh
    assert "SECURITY.md" in zh
    assert "CODE_OF_CONDUCT.md" in zh
    assert "ICLA.md" in zh
