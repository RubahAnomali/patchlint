from __future__ import annotations

from collections.abc import Iterable

from patchlint.core.model import Context, Finding
from patchlint.core.registry import rule


@rule(
    id="DL015",
    title="WORKDIR uses a relative path",
    severity="low",
)
def check(ctx: Context) -> Iterable[Finding]:
    """A `WORKDIR` instruction uses a relative path instead of an absolute path.

    Why it matters: relative `WORKDIR` paths depend on previous `WORKDIR`
    instructions, making it easy to copy or write files into unexpected
    directories when stages or base images change.

    Fix: use an absolute path starting with `/` (or a variable such as `$HOME`):

        WORKDIR /app
    """
    for instr in ctx.instructions:
        if instr.cmd != "WORKDIR":
            continue
        path = instr.args.strip()
        if path and not path.startswith(("/", "$")):
            yield ctx.finding(
                instr.line,
                f"WORKDIR `{path}` uses a relative path.",
                "Use an absolute path, e.g. `WORKDIR /app`.",
            )
