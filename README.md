# patchlint

A small, beginner-friendly security linter for config files. Every finding tells you **why** it matters and **how to fix it**.

[![PyPI](https://img.shields.io/pypi/v/patchlint)](https://pypi.org/project/patchlint/) [![CI](https://github.com/RubahAnomali/patchlint/actions/workflows/ci.yml/badge.svg)](https://github.com/RubahAnomali/patchlint/actions/workflows/ci.yml)

> Status: early (v0.7.0), 22 built-in rules. Supports **Dockerfiles**, **GitHub Actions workflows**, **composite actions** and **docker-compose files**. See the [roadmap](ROADMAP.md).

| Files | Found by a directory scan | Rule prefix |
|---|---|---|
| Dockerfiles | `Dockerfile`, `Dockerfile.*`, `*.dockerfile` | `DL` |
| GitHub Actions workflows | `.github/workflows/*.yml` / `*.yaml` | `GA` |
| GitHub composite actions | `action.yml` / `action.yaml` (any folder); only the step rules GA001 and GA002 run here | `GA` |
| docker-compose files | `compose.yml`, `docker-compose.yml`, `docker-compose.*.yml` and equivalent `.yaml` and `compose.*` variants (any folder) | `DC` |

## Install and try

```bash
pip install patchlint
patchlint scan .
patchlint list-rules
patchlint explain DL001
```

Example output:

```
Dockerfile:1: [DL001/high] Final stage runs as root (no non-root USER set).
    fix: Add `USER <non-root-user>` after installing packages.
.github/workflows/triage.yml:8: [GA002/high] `github.event.issue.title` is attacker-controlled and is pasted into the script.
    fix: Move it to `env:` and use the variable, quoted, in the script.
```

Exit code is `1` when findings exist, so it works in CI.

| Option | What it does |
|---|---|
| `--format json` | Machine-readable list of findings |
| `--format sarif` | [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html), for GitHub code scanning and IDEs |
| `-o FILE` | Write the report to a file instead of the terminal |
| `--exit-zero` | Exit `0` even with findings (useful before uploading a report) |
| `--rule ID` | Only run this rule (repeatable); overrides `disable` in the config |
| `--min-severity LEVEL` | Only report findings at or above `low`, `medium`, or `high` |
| `--config FILE` / `--no-config` | Use a specific config file, or ignore config files |

## New in v0.7.0

| Rule | Severity | What to change |
|---|---|---|
| `DL015` | Low | Use an absolute Dockerfile working directory such as `WORKDIR /app` instead of `WORKDIR app`. |
| `GA005` | Medium | Pin a workflow step's `docker://` image to its SHA-256 digest. A tag alone can change. |
| `GA007` | High | Replace workflow or job-level `permissions: write-all` with the individual permissions the job needs. |

Use `--min-severity` to set the lowest severity included in the report. For example, save this as `.github/workflows/example.yml`:

```yaml
name: example
on: push
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: docker://alpine:3.19
```

The first command reports both GA005 and GA007. The second reports only GA007.

```bash
patchlint scan .github/workflows/example.yml --min-severity medium
patchlint scan .github/workflows/example.yml --min-severity high
```

Both commands exit with status 1 because findings meet the threshold. Change the permissions to `contents: read` and the high-severity scan exits with status 0, even though GA005 still appears in the medium-severity report.

## Dockerfile, workflow, and Compose checks

| Rule | Reports | How to fix it |
|---|---|---|
| `DL012` | Dockerfile download commands that disable TLS verification, such as `curl --insecure`, `wget --no-check-certificate`, and `pip --trusted-host`. | Keep verification enabled and configure a trusted CA when needed. |
| `GA006` | Workflow steps that use `actions/checkout` with Git credential persistence enabled. | Set `persist-credentials: false` under the checkout step's `with:` block when later steps do not need authenticated Git. |
| `DC006` | Compose service images with no tag or the `latest` tag. | Pin a specific version tag or image digest. |

Composite actions are now scanned too. GA001 checks action references, and GA002 checks for untrusted expressions, including action inputs, interpolated into shell scripts.

Run a specific check against each kind of file:

```bash
patchlint scan Dockerfile --rule DL012
patchlint scan .github/workflows/ci.yml --rule GA006
patchlint scan compose.yml --rule DC006
patchlint scan action.yml --rule GA001 --rule GA002
```

For example, save this as `compose.yml` and run the DC006 command above:

```yaml
services:
  web:
    image: nginx:latest
```

```text
compose.yml:3: [DC006/medium] Image `nginx:latest` is not pinned to a version.
    fix: Pin a specific tag or digest, e.g. `python:3.12-slim`.

1 finding: 0 high, 1 medium, 0 low
```

The text report ends with counts by severity. Use JSON for scripts:

```bash
patchlint scan compose.yml --rule DC006 --format json -o findings.json --exit-zero
```

## Configuration

Put a `.patchlint.toml` in the folder you scan (or a `[tool.patchlint]` table in `pyproject.toml`):

```toml
disable = ["DL002"]              # turn rules off
exclude = ["tests/fixtures/*"]   # skip paths (globs relative to the scanned folder; * also matches /)

[severity]                       # change a rule's severity: low, medium or high
GA001 = "high"
```

Unknown keys, rule ids or severities stop the scan with an error that says what to fix, so typos never silently disable checks.

## Show findings in GitHub's Security tab

Upload SARIF to GitHub code scanning, and findings appear as alerts on the right lines, including in pull requests. The easiest way is the patchlint action. Add `.github/workflows/patchlint.yml`:

```yaml
name: patchlint
on:
  push:
    branches: [main]
  pull_request:
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write   # needed to upload SARIF
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: RubahAnomali/patchlint@c97cfa1e7cafc966e8037bba81cb24a4a9a00fa6 # v0.7.0
```

| Input | Default | What it does |
| --- | --- | --- |
| `path` | `.` | File or folder to scan. |
| `format` | `sarif` | `text`, `json` or `sarif`. Must be `sarif` when `upload-sarif` is `true`. |
| `upload-sarif` | `true` | Upload the SARIF report to code scanning. The job needs `security-events: write`. |

With `upload-sarif: true`, findings become code scanning alerts and the job does not fail. With `upload-sarif: false`, nothing is uploaded and the step fails when there are findings.

Without the action:

```yaml
name: patchlint
on:
  push:
    branches: [main]
  pull_request:
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write   # needed to upload SARIF
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.12"
      - run: pip install patchlint
      - run: patchlint scan . --format sarif -o patchlint.sarif --exit-zero
      - uses: github/codeql-action/upload-sarif@915412ff23e8b7659517e607487dbeae018f2934 # v4.39.5
        with:
          sarif_file: patchlint.sarif
```

Code scanning is free for public repositories. The actions are pinned to commit SHAs, which is what rule GA001 asks for.

## Use with pre-commit

Add patchlint to your `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/RubahAnomali/patchlint
    rev: v0.7.0
    hooks:
      - id: patchlint
```

The hook is available starting in v0.7.0. Test it from a local patchlint checkout with:

```bash
pre-commit try-repo . patchlint --all-files
```

When a matching file is staged, the hook scans the repository from its root
and respects `.patchlint.toml`. Findings stop the commit.

## Rule plugins

Company- or project-specific rules can live in their own package and are loaded automatically through the `patchlint.rules` entry point. See [docs/plugins.md](docs/plugins.md).

## Contribute in 30 minutes

Each rule is one small file. Pick an issue labelled
[`good first issue`](../../labels/good%20first%20issue), then:

```bash
pip install -e ".[dev]"
patchlint new-rule DL003 add_instead_of_copy      # Dockerfile rule + fixtures
patchlint new-rule GA099 example_workflow_rule    # example workflow rule + fixtures
patchlint new-rule DC099 example_compose_rule     # example Compose rule + fixtures
# edit the rule, edit the two fixtures, then:
pytest
```

Full walkthrough: [docs/first-rule-tutorial.md](docs/first-rule-tutorial.md) and [CONTRIBUTING.md](CONTRIBUTING.md).

## Project layout

```
src/patchlint/
  rules/dockerfile/       one file per Dockerfile rule (DL001_root_user.py ...)
  rules/github_actions/   one file per workflow rule (GA001_unpinned_action.py ...)
  rules/compose/          one file per docker-compose rule (DC001_privileged_container.py ...)
  parsers/                file-format parsers
  core/               rule registry, runner, data types
tests/fixtures/<ID>/{bad,good}/   one file in each; every rule needs both
```

## License

MIT, see [LICENSE](LICENSE). Report vulnerabilities privately: see [SECURITY.md](SECURITY.md).
