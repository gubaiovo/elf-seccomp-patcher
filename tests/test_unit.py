from __future__ import annotations

import pytest

import patcher


def evaluate_filter(instructions: list[int], arch: int, syscall: int) -> int:
    accumulator = 0
    pc = 0
    while pc < len(instructions):
        instruction = instructions[pc]
        code = instruction & 0xFFFF
        jump_true = (instruction >> 16) & 0xFF
        jump_false = (instruction >> 24) & 0xFF
        value = (instruction >> 32) & 0xFFFFFFFF
        if code == patcher.BPF_LD_W_ABS:
            accumulator = syscall if value == 0 else arch
            pc += 1
        elif code == patcher.BPF_JMP_JEQ:
            pc += 1 + (jump_true if accumulator == value else jump_false)
        elif code == patcher.BPF_JMP_JGE:
            pc += 1 + (jump_true if accumulator >= value else jump_false)
        elif code == patcher.BPF_RET:
            return value
        else:
            raise AssertionError(f"unexpected cBPF opcode 0x{code:x}")
    raise AssertionError("filter terminated without BPF_RET")


def test_seccomp_filter_decisions() -> None:
    instructions = patcher.build_seccomp_filter({42, 59, 322})
    assert (
        evaluate_filter(instructions, patcher.AUDIT_ARCH_X86_64, 1)
        == patcher.SECCOMP_RET_ALLOW
    )
    assert (
        evaluate_filter(instructions, patcher.AUDIT_ARCH_X86_64, 59)
        == patcher.SECCOMP_RET_KILL_PROCESS
    )
    assert (
        evaluate_filter(instructions, patcher.AUDIT_ARCH_X86_64, 322)
        == patcher.SECCOMP_RET_KILL_PROCESS
    )
    assert (
        evaluate_filter(instructions, 0x40000003, 1)
        == patcher.SECCOMP_RET_KILL_PROCESS
    )
    assert (
        evaluate_filter(
            instructions,
            patcher.AUDIT_ARCH_X86_64,
            patcher.X32_SYSCALL_BIT,
        )
        == patcher.SECCOMP_RET_KILL_PROCESS
    )


def test_policy_rejects_an_allowed_parent_of_flag() -> None:
    with pytest.raises(patcher.PatchError, match="contains protected path"):
        patcher.validate_policy(["/etc"], ["/tmp"], ["/etc/flag"])


def test_policy_accepts_default_flag_layout() -> None:
    patcher.validate_policy(
        ["/lib", "/lib64", "/usr", "/etc", "/dev", "/opt/service"],
        ["/tmp"],
        ["/flag"],
    )
