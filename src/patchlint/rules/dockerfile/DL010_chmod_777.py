from __future__ import annotations

import re
import shlex
from collections.abc import Iterable

from patchlint.core.model import Context, Finding
from patchlint.core.registry import rule

# Match whole shell words before treating punctuation as a command separator.
SHELL_TOKEN = re.compile(
    r"(?P<comment>#[^\n]*)|(?P<separator>[;|&\n]+)|"
    r"""(?P<word>(?:'[^']*'|"(?:\\.|[^"\\])*"|\\.|[^\s'";|&\\])+)|(?P<invalid>\S)"""
)

# Words that can come before the real command without being the command.
PREFIXES = {
    "if",
    "then",
    "else",
    "elif",
    "do",
    "while",
    "until",
    "time",
    "!",
    "sudo",
    "env",
    "exec",
}

# `find ... -exec chmod 777 {} +` runs chmod too.
FIND_EXEC = {"-exec", "-execdir", "-ok", "-okdir"}

OCTAL_777 = re.compile(r"0?777")
SYMBOLIC_CLAUSE = re.compile(r"(?P<who>[ugoa]*)(?P<op>[-+=])(?P<perms>[rwxXst]*)")


def _commands(body: str) -> Iterable[list[str]]:
    """Yield the words of each simple shell command, minus leading prefixes."""
    words: list[str] = []
    for token in SHELL_TOKEN.finditer(body + "\n"):
        if token.lastgroup == "word":
            words.extend(shlex.split(token[0]))
            continue
        if token.lastgroup == "invalid":
            return
        while words and (
            ("=" in words[0] and not words[0].startswith("-")) or words[0] in PREFIXES
        ):
            words = words[1:]
        if words:
            yield words
        words = []


def _world_rwx(mode: str) -> bool:
    """Is this chmod mode `777` (also `0777`) or a symbolic `a+rwx` / `ugo+rwx`?"""
    if OCTAL_777.fullmatch(mode):
        return True
    for clause in mode.split(","):
        match = SYMBOLIC_CLAUSE.fullmatch(clause)
        if not match or match["op"] == "-":
            continue
        who = set(match["who"])
        if ("a" in who or who >= {"u", "g", "o"}) and set(match["perms"]) >= {"r", "w", "x"}:
            return True
    return False


def _chmod_mode(words: list[str]) -> str | None:
    """The mode a `chmod` (or `find -exec chmod`) command sets, else None."""
    program = words[0].rsplit("/", 1)[-1]
    if program == "find":
        for index, word in enumerate(words):
            if word in FIND_EXEC:
                return _chmod_mode(words[index + 1 :]) if words[index + 1 :] else None
        return None
    if program != "chmod":
        return None
    args = words[1:]
    for arg in args:
        if arg.startswith("--reference"):
            return None
        if not arg.startswith("-"):
            return arg
    return None


@rule(id="DL010", title="chmod 777 in RUN", severity="medium", cwe=732)
def check(ctx: Context) -> Iterable[Finding]:
    """A `RUN` instruction makes files world-writable with `chmod 777`.

    Flags mode `777` (also `0777` and `chmod -R 777`) and the symbolic
    equivalents `a+rwx`, `a=rwx` and `ugo+rwx`, including inside
    `find ... -exec chmod`.

    Why it matters: a world-writable file can be modified by any process in
    the container, so a compromised service can replace binaries or scripts
    that another user (or root) will later run (CWE-732).

    Fix: give the narrowest mode that works, and make the owner the user that
    needs to write.

        RUN chown -R app:app /app/data && chmod -R 750 /app/data

    Note: `1777` (the sticky bit, as used for `/tmp`) and modes such as `755`
    or `a+x` are not reported.
    """
    for ins in ctx.instructions:
        if ins.cmd != "RUN":
            continue
        for words in _commands(ins.args):
            mode = _chmod_mode(words)
            if mode is not None and _world_rwx(mode):
                yield ctx.finding(
                    ins.line,
                    f"`chmod {mode}` makes files writable by every user.",
                    "Use the narrowest mode that works (e.g. `755` or `750`) "
                    "and `chown` the files to the user that needs to write.",
                )
                break
