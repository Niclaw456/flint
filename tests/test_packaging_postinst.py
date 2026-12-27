"""Regression test for a real on-device bug: upgrading the .deb in place
(same version number, different source) silently kept running the
PREVIOUS install's code, because postinst's `pip install` had no
`--force-reinstall` and pip treats an unchanged version as already
satisfied — skipping the reinstall even though /opt/flint's source files
were just freshly overwritten by dpkg.

packaging/deploy.sh (used by `make deploy`/`make sync-live`) already got
this right; postinst (used by every plain `.deb` install/upgrade) did not.
This test guards both scripts so the two installers can't drift apart on
exactly the flag that matters here.
"""
from __future__ import annotations

from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]


def _pip_install_lines(script_text: str) -> list[str]:
    return [line for line in script_text.splitlines() if "pip" in line and "install" in line]


def test_postinst_pip_install_force_reinstalls_flint():
    postinst = (_REPO_ROOT / "packaging/postinst").read_text()
    lines = _pip_install_lines(postinst)
    flint_install_lines = [line for line in lines if "INSTALL_DIR" in line]
    assert flint_install_lines, "postinst must pip-install the flint package from $INSTALL_DIR"
    for line in flint_install_lines:
        assert "--force-reinstall" in line, (
            "postinst's `pip install ... $INSTALL_DIR` must pass --force-reinstall — "
            "without it, re-running postinst (a .deb upgrade with an unchanged "
            "version number) silently keeps the previous install's code, since "
            "pip sees the requirement as already satisfied and skips reinstalling."
        )
        assert "--no-deps" in line, (
            "must keep --no-deps too — every runtime dependency is provided via "
            "--system-site-packages, and pip must never try to reach the network "
            "or compile anything during a postinst run"
        )


def test_deploy_script_pip_install_still_force_reinstalls_flint():
    # Guards against the two installers drifting apart again in the future.
    deploy = (_REPO_ROOT / "packaging/deploy.sh").read_text()
    lines = _pip_install_lines(deploy)
    flint_install_lines = [line for line in lines if "/opt/flint" in line]
    assert flint_install_lines, "deploy.sh must pip-install flint from /opt/flint"
    for line in flint_install_lines:
        assert "--force-reinstall" in line
        assert "--no-deps" in line
