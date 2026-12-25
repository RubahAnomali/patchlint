from __future__ import annotations

import json
import shlex
from collections.abc import Iterable

from patchlint.core.model import Context, Finding
from patchlint.core.registry import rule


def _commands(body: str) -> Iterable[list[str]]:
    if body.startswith("["):
        try:
            args = json.loads(body)
        except ValueError:
            return
        if isinstance(args, list) and all(isinstance(arg, str) for arg in args):
            yield args
        return

    # Keep options local to each command, even in a chained RUN.
    lexer = shlex.shlex(body, posix=True, punctuation_chars=";&|()")
    lexer.whitespace_split = True
    command: list[str] = []
    try:
        for word in lexer:
            if word in {";", "&&", "||", "|", "&", "(", ")"}:
                if command:
                    yield command
                command = []
            else:
                command.append(word)
    except ValueError:
        return  # Incomplete shell quoting.
    if command:
        yield command


@rule(id="DL014", title="apk add without --no-cache", severity="low")
def check(ctx: Context) -> Iterable[Finding]:
    """An Alpine package installation uses the local APK cache.

    Why it matters: package indexes left in a Docker layer increase image size
    and can become stale.

    Fix: pass --no-cache to apk when installing packages.

        RUN apk add --no-cache curl
    """
    for ins in ctx.instructions:
        if ins.cmd != "RUN":
            continue
        for args in _commands(ins.args):
            if not args or args[0] not in {"apk", "/sbin/apk"} or "--no-cache" in args:
                continue
            subcommand = next((arg for arg in args[1:] if not arg.startswith("-")), None)
            if subcommand == "add":
                yield ctx.finding(
                    ins.line,
                    "`apk add` runs without `--no-cache`.",
                    "Use `apk add --no-cache` followed by the package names.",
                )
                break
