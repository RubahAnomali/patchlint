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
PREFIXES = {"if", "then", "else", "elif", "do", "while", "until", "time", "!", "env", "exec"}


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


@rule(id="DL007", title="sudo used inside RUN", severity="medium")
def check(ctx: Context) -> Iterable[Finding]:
    """A `RUN` instruction calls `sudo`.

    Why it matters: build steps already run as root unless a `USER`
    instruction changed that, so `sudo` adds nothing there. It usually means
    `sudo` was installed into the image, and a `sudo` binary in the final image
    gives an attacker who gets a shell an easy way to escalate privileges.

    Fix: drop `sudo` and run the step as root, then switch to an unprivileged
    user with `USER` once the privileged steps are done.

        RUN apt-get update && apt-get install -y --no-install-recommends curl
        USER app

    Note: only calls are reported. Installing the package
    (`apt-get install sudo`) or mentioning the word is not.
    """
    for ins in ctx.instructions:
        if ins.cmd != "RUN":
            continue
        if any(words[0].rsplit("/", 1)[-1] == "sudo" for words in _commands(ins.args)):
            yield ctx.finding(
                ins.line,
                "`sudo` is called in a RUN step.",
                "Remove `sudo`; build steps already run as root. "
                "Use `USER` to drop privileges afterwards.",
            )
