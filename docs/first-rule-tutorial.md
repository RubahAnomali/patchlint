# Your first rule in 30 minutes

This walkthrough takes you from cloning the repository to opening a pull request for a new `patchlint` rule.

We'll build an example Dockerfile rule (`DL099: avoid sudo`) from scratch. The same workflow applies to GitHub Actions (`GA`) and docker-compose (`DC`) rules.

---

## 1. Set up your environment

Fork the repository on GitHub, clone your fork, and install the dev dependencies:

```bash
git clone https://github.com/<your-username>/patchlint.git
cd patchlint
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

Verify everything passes before making changes:

```bash
pytest && ruff check . && mypy
```

---

## 2. Scaffold the rule and fixtures

Create a branch for your work, then run `patchlint new-rule`:

```bash
git checkout -b rule/DL099-avoid-sudo
patchlint new-rule DL099 avoid_sudo
```

This creates three files:

- `src/patchlint/rules/dockerfile/DL099_avoid_sudo.py` — the rule implementation
- `tests/fixtures/DL099/bad/Dockerfile` — a file that **must** trigger the rule
- `tests/fixtures/DL099/good/Dockerfile` — a file that **must not** trigger the rule

---

## 3. Implement the rule

Open `src/patchlint/rules/dockerfile/DL099_avoid_sudo.py`.

### Dockerfile rules (`ctx.instructions`)

For Dockerfile rules, `ctx.instructions` is a list of parsed instructions. Each instruction has:

- `.cmd` — uppercase instruction name (e.g. `"RUN"`, `"USER"`, `"WORKDIR"`)
- `.args` — the raw argument string after the command
- `.line` — 1-based line number in the file

```python
from __future__ import annotations

from collections.abc import Iterator

from patchlint.core.model import Context, Finding
from patchlint.core.registry import rule


@rule(
    id="DL099",
    title="Avoid using sudo in RUN instructions",
    filetype="dockerfile",
    severity="low",
    cwe="CWE-250",
)
def check(ctx: Context) -> Iterator[Finding]:
    """Flag RUN instructions that invoke sudo.

    Why it matters:
        Dockerfiles already run as root by default, so `sudo` is unnecessary
        and can introduce unpredictable privilege or PATH behavior.

    Fix:
        Remove `sudo` from the `RUN` command, or switch to a non-root `USER`
        only after installing system packages.
    """
    for instr in ctx.instructions:
        if instr.cmd == "RUN" and "sudo " in instr.args:
            yield ctx.finding(
                instr.line,
                "RUN instruction uses `sudo`.",
                "Remove `sudo` from the command.",
            )
```

### GitHub Actions rules (`iter_steps()` / `iter_jobs()`)

If you are writing a `GA` rule instead, `ctx.workflow` gives you the parsed workflow mapping. Use `iter_jobs()` and `iter_steps()` from `patchlint.parsers.workflow` (or `patchlint.parsers.github_actions`), and `.key_lines[...]` for exact line numbers:

```python
for job_id, job in iter_jobs(ctx.workflow):
    for step in iter_steps(job):
        uses = step.get("uses")
        if isinstance(uses, str) and uses.startswith("docker://") and "@sha256:" not in uses:
            line = step.key_lines.get("uses", step.line)
            yield ctx.finding(line, "...", "...")
```

See `src/patchlint/rules/github_actions/GA001_unpinned_action.py` for a complete example.

---

## 4. Write the `bad` and `good` fixtures

`pytest` automatically discovers every folder under `tests/fixtures/<RULE_ID>/` and asserts that:

- `bad/` produces at least one finding for that rule ID
- `good/` produces zero findings for that rule ID

Edit `tests/fixtures/DL099/bad/Dockerfile`:

```dockerfile
FROM python:3.12-slim
RUN sudo apt-get update
```

Edit `tests/fixtures/DL099/good/Dockerfile`:

```dockerfile
FROM python:3.12-slim
RUN apt-get update
```

---

## 5. Run tests, linter, and type checker

```bash
pytest
ruff check .
mypy
```

You can also test your rule's documentation output:

```bash
patchlint explain DL099
```

---

## 6. Open your pull request

Commit your changes and push your branch:

```bash
git add src/patchlint/rules/dockerfile/DL099_avoid_sudo.py tests/fixtures/DL099/
git commit -m "feat(rules): add DL099 avoid sudo"
git push -u origin rule/DL099-avoid-sudo
```

Open a pull request against `RubahAnomali/patchlint:main` and reference the issue in the description (e.g. `Closes #<issue-number>`).
