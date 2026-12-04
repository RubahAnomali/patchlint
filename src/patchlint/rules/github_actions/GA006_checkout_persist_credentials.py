from __future__ import annotations

from collections.abc import Iterable

from patchlint.core.model import Context, Finding
from patchlint.core.registry import rule
from patchlint.parsers.github_actions import YMap, iter_steps

CHECKOUT = "actions/checkout"


@rule(
    id="GA006",
    title="Checkout persists the GitHub token",
    severity="medium",
    cwe=522,
)
def check(ctx: Context) -> Iterable[Finding]:
    """A step uses ``actions/checkout`` without ``persist-credentials: false``.

    Why it matters: by default ``actions/checkout`` writes the ``GITHUB_TOKEN``
    into ``.git/config``. Every later step in the job can read it, and so can
    anything that uploads the workspace, such as an artifact. A leaked token
    lets an attacker act on your repository with the job's permissions.

    Fix: turn credential persistence off unless a later step really needs to
    run authenticated ``git`` commands.

        - uses: actions/checkout@<40-character-sha> # v4.2.2
          with:
            persist-credentials: false
    """
    if ctx.workflow is None:
        return
    for _job_id, step in iter_steps(ctx.workflow):
        uses = step.get("uses")
        if not isinstance(uses, str) or uses.partition("@")[0].strip().lower() != CHECKOUT:
            continue
        options = step.get("with")
        if isinstance(options, YMap):
            value = options.get("persist-credentials")
            if value is False or (isinstance(value, str) and value.strip().lower() == "false"):
                continue
        yield ctx.finding(
            step.key_lines.get("uses", step.line),
            "`actions/checkout` leaves the GitHub token in `.git/config` for later steps.",
            "Add `with: persist-credentials: false` to this checkout step.",
        )
