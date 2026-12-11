import json
from pathlib import Path

from patchlint.cli import main
from patchlint.parsers.dockerfile import parse


def test_parser_joins_continuations_and_skips_comments() -> None:
    ins = parse("# c\nFROM a:1\nRUN x \\\n  && y\n")
    assert [(i.line, i.cmd, i.args) for i in ins] == [(2, "FROM", "a:1"), (3, "RUN", "x && y")]


def test_cli_exit_codes(tmp_path: Path) -> None:
    bad = tmp_path / "Dockerfile"
    bad.write_text("FROM python:latest\n", encoding="utf-8")
    assert main(["scan", str(bad)]) == 1
    bad.write_text(
        "FROM python:3.12-slim\nUSER app\nHEALTHCHECK CMD true\n", encoding="utf-8"
    )
    assert main(["scan", str(bad)]) == 0


def test_new_rule_scaffold(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.chdir(tmp_path)
    assert main(["new-rule", "DL999", "demo_rule"]) == 0
    assert (tmp_path / "src/patchlint/rules/dockerfile/DL999_demo_rule.py").is_file()
    assert (tmp_path / "tests/fixtures/DL999/bad/Dockerfile").is_file()
    assert main(["new-rule", "bad-id", "x"]) == 2


def test_new_workflow_rule_scaffold(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.chdir(tmp_path)
    assert main(["new-rule", "GA999", "demo_rule"]) == 0
    rule_file = tmp_path / "src/patchlint/rules/github_actions/GA999_demo_rule.py"
    assert "iter_steps" in rule_file.read_text(encoding="utf-8")
    assert (tmp_path / "tests/fixtures/GA999/bad/workflow.yml").is_file()


def test_python_dash_m_runs_the_cli() -> None:
    import subprocess
    import sys

    result = subprocess.run(
        [sys.executable, "-m", "patchlint", "--version"], capture_output=True, text=True
    )
    assert result.returncode == 0 and result.stdout.strip()


def test_cli_text_summary_by_severity(tmp_path: Path, capsys) -> None:  # type: ignore[no-untyped-def]
    bad = tmp_path / "Dockerfile"
    bad.write_text("FROM python:latest\n", encoding="utf-8")

    def expected(args: list[str]) -> tuple[int, str]:
        main(["scan", str(bad), "--format", "json", *args])
        found = json.loads(capsys.readouterr().out)
        sev = [f["severity"] for f in found]
        high, med, low = (sev.count(x) for x in ("high", "medium", "low"))
        return len(sev), f"{high} high, {med} medium, {low} low"

    n, counts = expected([])
    assert n >= 2
    main(["scan", str(bad)])
    assert capsys.readouterr().out.rstrip("\n").splitlines()[-1] == f"{n} findings: {counts}"

    n, counts = expected(["--rule", "DL001"])
    assert n == 1
    main(["scan", str(bad), "--rule", "DL001"])
    assert capsys.readouterr().out.rstrip("\n").splitlines()[-1] == f"1 finding: {counts}"


def test_min_severity_filters_findings_and_exit_code(tmp_path: Path) -> None:
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text("FROM python:latest\n", encoding="utf-8")
    # DL001 (missing USER) is high; DL002 (unpinned FROM) is medium.
    assert main(["scan", str(dockerfile), "--rule", "DL002", "--min-severity", "high"]) == 0
    assert main(["scan", str(dockerfile), "--rule", "DL002", "--min-severity", "medium"]) == 1
