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

APT_PROGRAMS = {"apt-get", "apt"}

# apt options that take their value as the next word.
APT_VALUE_OPTIONS = {"-o", "-c", "-t", "--option", "--config-file", "--target-release"}

# `APT::Install-Recommends=false`, or `APT::Install-Recommends "0";` in a config file.
RECOMMENDS_OFF = re.compile(r"Install-Recommends\W{0,4}(?:false|0|no)\b", re.IGNORECASE)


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


def _apt_install_args(words: list[str]) -> list[str] | None:
    """The arguments of an `apt-get install` / `apt install` command, else None."""
    if words[0].rsplit("/", 1)[-1] not in APT_PROGRAMS:
        return None
    args = words[1:]
    skip = False
    for arg in args:
        if skip:
            skip = False
        elif arg in APT_VALUE_OPTIONS:
            skip = True
        elif not arg.startswith("-"):
            return args if arg == "install" else None
    return None


@rule(id="DL005", title="apt-get install without --no-install-recommends", severity="low")
def check(ctx: Context) -> Iterable[Finding]:
    """A `RUN` runs `apt-get install` without `--no-install-recommends`.

    Why it matters: by default apt also installs every package a package
    merely "recommends". Those are software you did not ask for, which makes the
    image bigger and gives it more code to patch and attack.

    Fix: add the flag, and install only what the image needs.

        RUN apt-get update \\
         && apt-get install -y --no-install-recommends curl \\
         && rm -rf /var/lib/apt/lists/*

    Note: `apt install` is checked too. A command is not reported when it
    passes `--no-install-recommends` or `-o APT::Install-Recommends=false`, or
    when a `RUN` at or before it turned recommends off in an apt config file.
    """
    recommends_off = False
    for ins in ctx.instructions:
        if ins.cmd != "RUN":
            continue
        if "apt.conf" in ins.args and RECOMMENDS_OFF.search(ins.args):
            recommends_off = True
        for words in _commands(ins.args):
            args = _apt_install_args(words)
            if args is None:
                continue
            if "--no-install-recommends" in args or any(RECOMMENDS_OFF.search(a) for a in args):
                continue
            if not recommends_off:
                yield ctx.finding(
                    ins.line,
                    "`apt-get install` runs without `--no-install-recommends`, "
                    "so recommended packages are installed too.",
                    "Add `--no-install-recommends` to the install command.",
                )
            break
