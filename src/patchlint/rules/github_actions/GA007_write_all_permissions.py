from __future__ import annotations

from collections.abc import Iterable

from patchlint.core.model import Context, Finding
from patchlint.core.registry import rule
from patchlint.parsers.github_actions import YMap, iter_jobs


@rule(
    id="GA007",
    title="Workflow or job grants `permissions: write-all`",
    severity="high",
    cwe=250,
)
def check(ctx: Context) -> Iterable[Finding]:
    """A workflow or job sets `permissions: write-all`.

    Why it matters: `write-all` grants the `GITHUB_TOKEN` write access to every
    repository scope, far more than almost any workflow needs. If any step or
    action is compromised, the attacker can push code, create releases, or modify
    issues and pull requests.

    Fix: grant only the minimum permissions required, e.g.:

        permissions:
          contents: read
    """
    if ctx.workflow is None:
        return
    yield from _check_permissions(ctx, ctx.workflow, "Workflow")
    for job_id, job in iter_jobs(ctx.workflow):
        yield from _check_permissions(ctx, job, f"Job `{job_id}`")


def _check_permissions(ctx: Context, node: YMap, scope: str) -> Iterable[Finding]:
    if node.get("permissions") == "write-all":
        yield ctx.finding(
            node.key_lines.get("permissions", node.line),
            f"{scope} sets `permissions: write-all`.",
            "Replace `write-all` with explicit, minimal permissions (e.g. `contents: read`).",
        )
