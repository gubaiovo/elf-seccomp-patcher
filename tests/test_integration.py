from __future__ import annotations

import platform
import signal
import struct
import subprocess
import sys
from pathlib import Path

import lief
import pytest


ROOT = Path(__file__).resolve().parents[1]
PATCHER = ROOT / "patcher.py"
FIXTURES = ROOT / "tests" / "fixtures"


pytestmark = pytest.mark.skipif(
    platform.system() != "Linux" or platform.machine() != "x86_64",
    reason="runtime injection tests require Linux x86-64",
)


def run(*arguments: object, check: bool = False) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(argument) for argument in arguments],
        text=True,
        capture_output=True,
        check=check,
    )


def compile_service(output: Path, pie: bool) -> None:
    flags = ["-O0", "-g", "-pthread"]
    flags.extend(["-fPIE", "-pie"] if pie else ["-fno-pie", "-no-pie"])
    run("gcc", *flags, FIXTURES / "service.c", "-o", output, check=True)


def patch(input_path: Path, output_path: Path, *extra: str) -> subprocess.CompletedProcess[str]:
    return run(sys.executable, PATCHER, input_path, "-o", output_path, *extra)


@pytest.mark.parametrize("pie", [False, True], ids=["no-pie", "pie"])
def test_runtime_guard_blocks_flag_exec_and_connect(tmp_path: Path, pie: bool) -> None:
    original = tmp_path / "service"
    protected = tmp_path / "service.protected"
    compile_service(original, pie)

    result = patch(original, protected)
    assert result.returncode == 0, result.stdout + result.stderr

    normal = run(protected, "normal")
    assert normal.returncode == 0
    assert normal.stdout == "OK\n"

    allowed_read = run(protected, "read", "/etc/hostname")
    assert allowed_read.returncode == 0
    assert allowed_read.stdout == "READ_OK\n"

    denied_read = run(protected, "read", "/flag")
    assert denied_read.returncode == 13
    assert denied_read.stdout == "DENIED:13\n"

    assert run(protected, "exec").returncode == -signal.SIGSYS
    assert run(protected, "connect").returncode == -signal.SIGSYS

    threaded = run(protected, "thread")
    assert threaded.returncode == 0
    assert threaded.stdout == "THREAD_OK\n"


def test_single_threaded_profile_blocks_clone(tmp_path: Path) -> None:
    original = tmp_path / "service"
    protected = tmp_path / "service.protected"
    compile_service(original, True)
    result = patch(original, protected, "--single-threaded")
    assert result.returncode == 0, result.stdout + result.stderr
    assert run(protected, "thread").returncode == -signal.SIGSYS


def test_preserves_unwind_and_note_sections(tmp_path: Path) -> None:
    original = tmp_path / "exception"
    protected = tmp_path / "exception.protected"
    run(
        "g++",
        "-O0",
        "-g",
        "-fPIE",
        "-pie",
        FIXTURES / "exception.cpp",
        "-o",
        original,
        check=True,
    )
    before = lief.ELF.parse(str(original))
    assert before is not None
    before_eh_frame = bytes(before.get_section(".eh_frame").content)
    before_notes = {
        section.name: bytes(section.content)
        for section in before.sections
        if section.name.startswith(".note")
    }

    result = patch(original, protected)
    assert result.returncode == 0, result.stdout + result.stderr
    executed = run(protected)
    assert executed.returncode == 0
    assert executed.stdout == "CAUGHT\n"

    after = lief.ELF.parse(str(protected))
    assert after is not None
    guard_segment = next(
        segment
        for segment in after.segments
        if after.header.entrypoint == segment.virtual_address
    )
    guard_content = bytes(guard_segment.content)
    assert b"AWDGUARD64-V1" in guard_content
    relocated_start = after.get_symbol("_start").value
    assert struct.pack("<Q", relocated_start) in guard_content
    assert bytes(after.get_section(".eh_frame").content) == before_eh_frame
    assert {
        section.name: bytes(section.content)
        for section in after.sections
        if section.name.startswith(".note")
    } == before_notes


def test_rejects_repatch_and_unsafe_policy(tmp_path: Path) -> None:
    original = tmp_path / "service"
    protected = tmp_path / "service.protected"
    twice = tmp_path / "service.twice"
    compile_service(original, True)
    assert patch(original, protected).returncode == 0

    repatch = patch(protected, twice)
    assert repatch.returncode != 0
    assert "already protected" in repatch.stdout

    conflict = patch(
        original,
        twice,
        "--protected-path",
        "/etc/awd-flag",
    )
    assert conflict.returncode != 0
    assert "contains protected path" in conflict.stdout
