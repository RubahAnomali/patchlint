from __future__ import annotations

from collections.abc import Iterable

from patchlint.core.model import Context, Finding
from patchlint.core.registry import rule
from patchlint.parsers.github_actions import iter_steps


@rule(
    id="GA005",
    title="Docker action image not pinned by digest",
    severity="medium",
    cwe=829,
)
def check(ctx: Context) -> Iterable[Finding]:
    """A step uses a `docker://` action image without a `@sha256:` digest.

    Why it matters: `uses: docker://image:tag` pulls whatever the mutable tag
    points to at workflow runtime. A re-tagged or compromised image runs inside
    your workflow with access to its environment and secrets.

    Fix: pin the image by its SHA-256 digest:

        - uses: docker://alpine@sha256:<64-character-hex-digest>
    """
    doc = ctx.workflow if ctx.workflow is not None else ctx.action
    if doc is None:
        return
    for _job_id, step in iter_steps(doc):
        uses = step.get("uses")
        if isinstance(uses, str) and uses.startswith("docker://") and "@sha256:" not in uses:
            yield ctx.finding(
                step.key_lines.get("uses", step.line),
                f"`{uses}` is not pinned by a `@sha256:` digest.",
                "Pin the Docker image by digest, e.g. `docker://image@sha256:<digest>`.",
            )
