from __future__ import annotations

import re
import shlex
from collections.abc import Iterable

from patchlint.core.model import Context, Finding
from patchlint.core.registry import rule

# Split a RUN body into simple commands at shell separators. Quoting is handled
# per command by shlex, so a separator inside quotes only costs precision.
SEPARATORS = re.compile(r"\s*(?:&&|\|\||[;|&\n])\s*")

# curl short options that take a value: in a cluster such as `-fsSLo file`,
# everything after one of these letters is that option's value, not a flag.
CURL_VALUE_OPTS = set("oHudXAebcTwxrmEKCYyzQtFP")

PIP_PROGRAMS = re.compile(r"pip(?:3(?:\.\d+)?)?")
PYTHON_PROGRAMS = re.compile(r"python(?:3(?:\.\d+)?)?")


def _strip_comment(line: str) -> str:
    """Drop a trailing ` # ...` comment; `#` only starts one at the start or after whitespace."""
    for index, char in enumerate(line):
        if char == "#" and (index == 0 or line[index - 1].isspace()):
            return line[:index]
    return line


def _commands(body: str) -> Iterable[list[str]]:
    """Each simple command in a RUN body as a list of words."""
    text = "\n".join(_strip_comment(line) for line in body.replace("\\\n", " ").splitlines())
    for part in SEPARATORS.split(text):
        try:
            words = shlex.split(part)
        except ValueError:
            words = part.split()
        while words and (
            "=" in words[0] and not words[0].startswith("-") or words[0] in {"sudo", "env", "exec"}
        ):
            words = words[1:]  # skip `VAR=value`, `sudo`, `env` in front of the program
        if words:
            yield words


def _curl_insecure(args: list[str]) -> bool:
    for arg in args:
        if arg == "--":
            return False
        if arg == "--insecure":
            return True
        if arg.startswith("-") and not arg.startswith("--"):
            for letter in arg[1:]:
                if letter == "k":
                    return True
                if letter in CURL_VALUE_OPTS:
                    break
    return False


def _pip_args(words: list[str]) -> list[str] | None:
    """The arguments of a pip invocation (`pip ...` or `python -m pip ...`), else None."""
    program = words[0].rsplit("/", 1)[-1]
    if PIP_PROGRAMS.fullmatch(program):
        return words[1:]
    if PYTHON_PROGRAMS.fullmatch(program) and words[1:3] == ["-m", "pip"]:
        return words[3:]
    return None


def _insecure_flag(words: list[str]) -> str | None:
    program = words[0].rsplit("/", 1)[-1]
    args = words[1:]
    if program == "curl" and _curl_insecure(args):
        return "curl -k/--insecure"
    if program == "wget" and "--no-check-certificate" in args:
        return "wget --no-check-certificate"
    pip_args = _pip_args(words)
    if pip_args is not None and any(
        a == "--trusted-host" or a.startswith("--trusted-host=") for a in pip_args
    ):
        return "pip --trusted-host"
    return None


@rule(id="DL012", title="TLS verification disabled in downloads", severity="medium", cwe=295)
def check(ctx: Context) -> Iterable[Finding]:
    """A `RUN` line downloads with certificate checks turned off.

    Flags `curl -k` / `--insecure` (also inside a cluster such as `-fsSLk`),
    `wget --no-check-certificate`, and `pip --trusted-host` (including
    `python -m pip`).

    Why it matters: these flags accept any TLS certificate, so anyone on the
    network path between the build and the server (a proxy, a compromised
    mirror, a hostile Wi-Fi) can swap the file for their own and it is built
    into the image without a warning (CWE-295). `--trusted-host` does the same
    for a pip index and also allows plain http.

    Fix: keep verification on and give the tool the CA it needs instead.

        RUN curl -fsSL --cacert /etc/ssl/certs/internal-ca.pem https://example.com/tool
        RUN pip install --cert /etc/ssl/certs/internal-ca.pem \\
            --index-url https://pypi.example.com/simple requests

    For a public host, simply drop the flag; install `ca-certificates` first if
    the base image lacks it.
    """
    for ins in ctx.instructions:
        if ins.cmd != "RUN":
            continue
        for words in _commands(ins.args):
            flag = _insecure_flag(words)
            if flag:
                yield ctx.finding(
                    ins.line,
                    f"`{flag}` turns off TLS certificate verification for this download.",
                    "Remove the flag and trust the server's CA instead "
                    "(`--cacert`, `--ca-certificate`, `pip --cert`).",
                )
                break
