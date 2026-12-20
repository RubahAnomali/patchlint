from __future__ import annotations

import json
from collections.abc import Iterable

from patchlint.core.model import Context, Finding
from patchlint.core.registry import rule

TAR_SUFFIXES = (".tar", ".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst", ".tgz", ".tbz2", ".txz")


def _sources(args: str) -> list[str]:
    """Read either form of ADD, leaving out the final destination."""
    if not args.startswith("["):
        return args.split()[:-1]

    try:
        paths = json.loads(args)
    except json.JSONDecodeError:
        return []
    if not isinstance(paths, list) or not all(isinstance(path, str) for path in paths):
        return []
    return paths[:-1]


@rule(id="DL003", title="ADD used instead of COPY", severity="medium", cwe=None)
def check(ctx: Context) -> Iterable[Finding]:
    """Flag `ADD` for ordinary local files or remote downloads without a checksum.

    Why it matters: `ADD` can fetch remote content or unpack local archives
    unexpectedly. CIS Docker Benchmark 4.9 recommends `COPY` for simple copies.

    Fix: use `COPY` for files and directories. Reserve `ADD` for extracting
    local tar archives or downloading a file pinned with `--checksum`.

        COPY app.py /app/
    """
    for ins in ctx.instructions:
        if ins.cmd != "ADD":
            continue

        args = ins.args
        has_checksum = False
        while args.startswith("--"):
            flag, _, args = args.partition(" ")
            args = args.lstrip()
            name, _, value = flag.partition("=")
            if name == "--checksum" and value:
                has_checksum = True

        for source in _sources(args):
            path = source.lower()
            if path.startswith(("http://", "https://")):
                if has_checksum:
                    continue
                yield ctx.finding(
                    ins.line,
                    "`ADD` downloads a remote file without a checksum.",
                    "Pin the download with `ADD --checksum=sha256:<digest>`.",
                )
                break
            if not path.endswith(TAR_SUFFIXES):
                yield ctx.finding(
                    ins.line,
                    "`ADD` copies a local path that is not a tar archive.",
                    "Replace `ADD` with `COPY`.",
                )
                break
