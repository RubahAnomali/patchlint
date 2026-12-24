from pathlib import Path

import pytest

from patchlint.core.runner import scan


@pytest.mark.parametrize(
    ("run", "flagged"),
    [
        ("sudo apt-get update", True),
        ("apt-get update && sudo apt-get install -y curl", True),
        ("echo 'x' | sudo tee /etc/motd", True),
        ("make; sudo make install", True),
        ("FOO=1 sudo make", True),
        ("/usr/bin/sudo make", True),
        ("env FOO=1 sudo make", True),
        ("if [ -f /x ]; then sudo rm /x; fi", True),
        ("apt-get install -y sudo", False),
        ("echo sudo", False),
        ("echo 'run sudo later'", False),
        ("visudo -c", False),
        ("useradd app  # sudo is not needed", False),
        ("useradd app  # sudo later; sudo make", False),
        ("apt-get install -y curl", False),
    ],
)
def test_dl007_sudo_in_run(tmp_path: Path, run: str, flagged: bool) -> None:
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text(f"FROM debian:12-slim\nRUN {run}\nUSER nobody\n")
    findings = scan(dockerfile, only=["DL007"])
    assert [f.line for f in findings] == ([2] if flagged else [])


def test_dl007_ignores_non_run_instructions(tmp_path: Path) -> None:
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text('FROM debian:12-slim\nCMD ["sudo", "app"]\nENV X=sudo\nUSER nobody\n')
    assert scan(dockerfile, only=["DL007"]) == []
