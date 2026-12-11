from __future__ import annotations

from collections.abc import Iterable

from patchlint.core.model import Context, Finding
from patchlint.core.registry import rule
from patchlint.parsers.compose import iter_services


@rule(id="DC006", title="Image without a version tag or with `latest`", severity="medium", cwe=1357)
def check(ctx: Context) -> Iterable[Finding]:
    """An `image:` value uses the `latest` tag or no tag at all.

    Why it matters: `latest` changes without warning, so deployments are not
    reproducible and a broken or compromised upstream image flows straight in.

    Fix: pin a specific version tag, or better a digest.

        image: python:3.12-slim
    """
    if ctx.compose is None:
        return
    for _, service in iter_services(ctx.compose):
        image = service.get("image")
        if not isinstance(image, str) or not image or "$" in image or "@sha256:" in image:
            continue

        name = image.rsplit("/", 1)[-1]
        _, _, tag = name.partition(":")
        if tag in ("", "latest"):
            yield ctx.finding(
                service.key_lines["image"],
                f"Image `{image}` is not pinned to a version.",
                "Pin a specific tag or digest, e.g. `python:3.12-slim`.",
            )
