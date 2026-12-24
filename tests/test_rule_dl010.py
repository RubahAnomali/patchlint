from pathlib import Path

import pytest

from patchlint.core.runner import scan


@pytest.mark.parametrize(
    ("run", "flagged"),
    [
        ("chmod 777 /app", True),
        ("chmod -R 777 /app", True),
        ("chmod --recursive 777 /app", True),
        ("chmod 0777 /app", True),
        ("chmod a+rwx /app", True),
        ("chmod -R a+rwx /app", True),
        ("chmod a=rwx /app", True),
        ("chmod ugo+rwx /app", True),
        ("chmod u+x,a+rwx /app", True),
        ("sudo chmod 777 /app", True),
        ("mkdir /app && chmod 777 /app", True),
        ("if [ -d /app ]; then chmod 777 /app; fi", True),
        ("FOO=1 chmod 777 /app", True),
        ("env FOO=1 chmod 777 /app", True),
        ("/bin/chmod 777 /app", True),
        ("find /app -type f -exec chmod 777 {} \\;", True),
        ("find /app -type f -exec chmod 777 {} +", True),
        ("chmod 755 /app", False),
        ("chmod -R 750 /app", False),
        ("chmod 1777 /tmp", False),
        ("chmod 770 /app", False),
        ("chmod 7777 /app", False),
        ("chmod +x /app/run.sh", False),
        ("chmod a+x /app/run.sh", False),
        ("chmod u+rwx /app", False),
        ("chmod ug+rwx /app", False),
        ("chmod a-rwx /app", False),
        ("chmod g+rwx,o-w /app", False),
        ("chmod --reference=/etc/passwd 777", False),
        ("find /app -exec chmod 755 {} +", False),
        ("find /app -name 777", False),
        ("echo chmod 777 /app", False),
        ("chown 777 /app", False),
        ("chmod 755 /app  # not chmod 777", False),
        ("chmod 755 /app  # note; chmod 777 /app", False),
    ],
)
def test_dl010_chmod_777(tmp_path: Path, run: str, flagged: bool) -> None:
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text(f"FROM debian:12-slim\nRUN {run}\nUSER nobody\n")
    findings = scan(dockerfile, only=["DL010"])
    assert [f.line for f in findings] == ([2] if flagged else [])


def test_dl010_reports_each_run_once(tmp_path: Path) -> None:
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text(
        "FROM debian:12-slim\n"
        "RUN chmod 777 /a && chmod -R a+rwx /b\n"
        "RUN chmod 777 /c\n"
        "USER nobody\n"
    )
    assert [f.line for f in scan(dockerfile, only=["DL010"])] == [2, 3]
