"""Fixture-driven tests: adding a rule needs no test code.

For every rule, the single file in tests/fixtures/<RULE_ID>/bad/ must trigger it
and the single file in tests/fixtures/<RULE_ID>/good/ must not.
"""

from pathlib import Path

import pytest

from patchlint.core.registry import load_rules
from patchlint.core.runner import scan

FIXTURES = Path(__file__).parent / "fixtures"
RULE_IDS = sorted(load_rules())


def fixture_file(rule_id: str, variant: str) -> Path:
    folder = FIXTURES / rule_id / variant
    files = [p for p in folder.iterdir() if p.is_file()] if folder.is_dir() else []
    assert len(files) == 1, f"{folder} must contain exactly one file"
    return files[0]


@pytest.mark.parametrize("rule_id", RULE_IDS)
def test_bad_fixture_triggers_rule(rule_id: str) -> None:
    findings = scan(fixture_file(rule_id, "bad"), only=[rule_id])
    assert any(f.rule_id == rule_id for f in findings)


@pytest.mark.parametrize("rule_id", RULE_IDS)
def test_good_fixture_is_clean(rule_id: str) -> None:
    assert scan(fixture_file(rule_id, "good"), only=[rule_id]) == []


@pytest.mark.parametrize("rule_id", RULE_IDS)
def test_rule_is_documented(rule_id: str) -> None:
    doc = load_rules()[rule_id].doc
    assert "Why it matters" in doc and "Fix" in doc


# Rules that also run on composite actions need an action fixture pair.
ACTION_RULE_IDS = [i for i in RULE_IDS if "action" in load_rules()[i].filetypes]


@pytest.mark.parametrize("rule_id", ACTION_RULE_IDS)
def test_bad_action_fixture_triggers_rule(rule_id: str) -> None:
    findings = scan(fixture_file(rule_id, "bad-action"), only=[rule_id])
    assert any(f.rule_id == rule_id for f in findings)


@pytest.mark.parametrize("rule_id", ACTION_RULE_IDS)
def test_good_action_fixture_is_clean(rule_id: str) -> None:
    assert scan(fixture_file(rule_id, "good-action"), only=[rule_id]) == []
    assert scan(fixture_file(rule_id, "good-action")) == []


def test_dl012_reports_each_insecure_download() -> None:
    findings = scan(fixture_file("DL012", "bad"), only=["DL012"])
    assert [finding.line for finding in findings] == [2, 3, 4, 5, 6, 7]


def test_dl014_checks_each_run_independently() -> None:
    findings = scan(fixture_file("DL014", "bad"), only=["DL014"])
    assert [finding.line for finding in findings] == [2, 3, 5, 6]
