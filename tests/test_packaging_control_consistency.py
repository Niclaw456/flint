"""Guards against the control.in / control-arm64.in / control-armhf.in files
drifting apart. All three declare the same package for different
architectures and should carry the same Depends/Recommends — only
Architecture (and, pre-existing, control-arm64.in's Maintainer line) are
expected to differ. Written after a real miss: a dependency (python3-serial,
for the ESP32-C5 slave monitor source's pyserial usage) was added to
control.in but initially forgotten in both arch-specific files, which are
what the actual arm64/armhf .deb builds use."""

from pathlib import Path

_PACKAGING = Path(__file__).resolve().parent.parent / "packaging"

# Lines that are expected/allowed to differ between the three files.
_IGNORED_PREFIXES = ("Architecture:", "Maintainer:")


def _depends_lines(path: Path) -> list[str]:
    lines = path.read_text().splitlines()
    return [line for line in lines if not line.startswith(_IGNORED_PREFIXES)]


def test_arch_specific_control_files_match_the_base_one():
    base = _depends_lines(_PACKAGING / "control.in")
    arm64 = _depends_lines(_PACKAGING / "control-arm64.in")
    armhf = _depends_lines(_PACKAGING / "control-armhf.in")

    assert arm64 == base, (
        "packaging/control-arm64.in has drifted from packaging/control.in "
        "(ignoring Architecture/Maintainer) — a dependency was probably "
        "added to one and not the other"
    )
    assert armhf == base, (
        "packaging/control-armhf.in has drifted from packaging/control.in "
        "(ignoring Architecture/Maintainer) — a dependency was probably "
        "added to one and not the other"
    )


def test_python3_serial_is_declared_for_the_c5_slave_pyserial_dependency():
    # pyproject.toml declares "pyserial" for the ESP32-C5 slave link
    # (flint/hal/real/_c5_link.py). The installed .deb's venv is created
    # with --system-site-packages and flint is pip-installed --no-deps
    # (packaging/postinst), so pyserial must come from the apt package
    # (python3-serial) in every control file, or it silently won't be
    # importable on a device that installed the .deb.
    for name in ("control.in", "control-arm64.in", "control-armhf.in"):
        text = (_PACKAGING / name).read_text()
        assert "python3-serial" in text, f"{name} is missing python3-serial"
