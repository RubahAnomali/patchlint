from __future__ import annotations

from collections.abc import Iterable

from patchlint.core.model import Context, Finding
from patchlint.core.registry import rule
from patchlint.parsers.github_actions import YMap, iter_steps

CHECKOUT = "actions/checkout"


@rule(
    id="GA006",
    title="Checkout persists Git credentials",
    severity="medium",
    cwe=522,
)
def check(ctx: Context) -> Iterable[Finding]:
    """A step uses ``actions/checkout`` without ``persist-credentials: false``.

    Why it matters: checkout keeps Git credentials available to later steps by
    default. Those steps can perform authenticated Git operations with the
    permissions granted to the checkout token or SSH key.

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
            "`actions/checkout` persists Git credentials for later steps.",
            "Add `with: persist-credentials: false` to this checkout step.",
        )
