from pathlib import Path

import pytest

from patchlint.core.runner import scan


def run_rule(tmp_path: Path, text: str) -> list[int]:
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text(text)
    return [f.line for f in scan(dockerfile, only=["DL005"])]


@pytest.mark.parametrize(
    ("run", "flagged"),
    [
        ("apt-get install -y curl", True),
        ("apt-get install curl", True),
        ("apt install -y curl", True),
        ("apt-get -y install curl", True),
        ("apt-get -o Dpkg::Options::=--force-confold install -y curl", True),
        ("apt-get update && apt-get install -y curl", True),
        ("DEBIAN_FRONTEND=noninteractive apt-get install -y curl", True),
        ("sudo apt-get install -y curl", True),
        ("/usr/bin/apt-get install -y curl", True),
        ("apt-get install -y --install-recommends curl", True),
        ("apt-get -o APT::Install-Recommends=true install -y curl", True),
        ("apt-get install -y --no-install-recommends curl", False),
        ("apt-get install --no-install-recommends -y curl", False),
        ("apt-get --no-install-recommends install -y curl", False),
        ("apt install -y --no-install-recommends curl", False),
        ("apt-get -o APT::Install-Recommends=false install -y curl", False),
        ("apt-get install -y -o APT::Install-Recommends=0 curl", False),
        ("apt-get install -y -oAPT::Install-Recommends=false curl", False),
        ("apt-get update", False),
        ("apt-get upgrade -y", False),
        ("apt-get remove -y curl", False),
        ("apt-get clean", False),
        ("apt-get -t bookworm-backports update", False),
        ("echo apt-get install curl", False),
        ("apt-get update  # apt-get install curl", False),
        ("apt-get update  # note; apt-get install curl", False),
        ("apk add curl", False),
        ("pip install requests", False),
    ],
)
def test_dl005_apt_install(tmp_path: Path, run: str, flagged: bool) -> None:
    text = f"FROM debian:12-slim\nRUN {run}\nUSER nobody\n"
    assert run_rule(tmp_path, text) == ([2] if flagged else [])


def test_dl005_value_option_is_not_the_subcommand(tmp_path: Path) -> None:
    text = "FROM debian:12-slim\nRUN apt-get -t install update\nUSER nobody\n"
    assert run_rule(tmp_path, text) == []


def test_dl005_checks_every_run_and_reports_each_once(tmp_path: Path) -> None:
    text = (
        "FROM debian:12-slim\n"
        "RUN apt-get install -y a && apt-get install -y b\n"
        "RUN apt-get install -y --no-install-recommends c\n"
        "RUN apt-get install -y d && apt-get install -y --no-install-recommends e\n"
        "USER nobody\n"
    )
    assert run_rule(tmp_path, text) == [2, 4]


def test_dl005_second_install_in_same_run_is_checked(tmp_path: Path) -> None:
    text = (
        "FROM debian:12-slim\n"
        "RUN apt-get install -y --no-install-recommends a && apt-get install -y b\n"
        "USER nobody\n"
    )
    assert run_rule(tmp_path, text) == [2]


APT_CONF = "echo 'APT::Install-Recommends \"false\";' > /etc/apt/apt.conf.d/01norecommends"


def test_dl005_apt_config_turns_recommends_off_for_later_installs(tmp_path: Path) -> None:
    text = f"FROM debian:12-slim\nRUN {APT_CONF}\nRUN apt-get install -y curl\nUSER nobody\n"
    assert run_rule(tmp_path, text) == []


def test_dl005_apt_config_in_same_run_applies(tmp_path: Path) -> None:
    text = f"FROM debian:12-slim\nRUN {APT_CONF} && apt-get install -y curl\nUSER nobody\n"
    assert run_rule(tmp_path, text) == []


def test_dl005_installs_before_the_apt_config_are_still_reported(tmp_path: Path) -> None:
    text = f"FROM debian:12-slim\nRUN apt-get install -y curl\nRUN {APT_CONF}\nUSER nobody\n"
    assert run_rule(tmp_path, text) == [2]


def test_dl005_recommends_option_on_one_command_does_not_leak(tmp_path: Path) -> None:
    text = (
        "FROM debian:12-slim\n"
        "RUN apt-get -o APT::Install-Recommends=false install -y a\n"
        "RUN apt-get install -y b\n"
        "USER nobody\n"
    )
    assert run_rule(tmp_path, text) == [3]
