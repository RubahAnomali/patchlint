from __future__ import annotations

from collections.abc import Iterable

from patchlint.core.model import Context, Finding
from patchlint.core.registry import rule

SSH_PORT = 22


def _exposes_ssh(token: str) -> bool:
    port, _, proto = token.partition("/")
    if proto.lower() not in {"", "tcp"}:
        return False
    low, dash, high = port.partition("-")
    if not low.isdigit() or (dash and not high.isdigit()):
        return False
    return int(low) <= SSH_PORT <= int(high or low)


@rule(id="DL009", title="EXPOSE 22 (SSH server in a container)", severity="medium")
def check(ctx: Context) -> Iterable[Finding]:
    """An `EXPOSE` instruction publishes port 22, the SSH port.

    Why it matters: running an SSH server inside a container adds a remote
    login surface that has to be patched, configured and credentialed like a
    separate host. `docker exec` (or `kubectl exec`) gives shell access
    without it.

    Fix: remove port 22 from `EXPOSE` and the SSH server from the image, and
    use `docker exec -it <container> sh` when you need a shell.

        EXPOSE 8080
    """
    for ins in ctx.instructions:
        if ins.cmd == "EXPOSE" and any(_exposes_ssh(t) for t in ins.args.split()):
            yield ctx.finding(
                ins.line,
                "EXPOSE includes port 22 (SSH).",
                "Remove port 22 and the SSH server; use `docker exec` for shell access.",
            )
