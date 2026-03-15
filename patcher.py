#!/usr/bin/env python3
import lief
from pwn import *
import os

CONFIG = {
    'MODE': 'BLACKLIST', 
    'SYSCALLS': [
        'execve',   
        'execveat', 
        'fork', 
        'vfork',
        'clone',  
        'clone3',  
        'open',
        'openat',
        'read',
        'write'
    ]
}

binary_path = "./ret2text"          
output_path = "./pwn_patched"   
context.arch = 'amd64'          
context.log_level = 'debug'

def generate_dynamic_bpf(mode, syscall_names):
    BPF_LD_W_ABS = 0x20
    BPF_JMP_JEQ = 0x15
    BPF_JMP_JGE = 0x35
    BPF_RET = 0x06
    SECCOMP_RET_KILL = 0x00000000
    SECCOMP_RET_ALLOW = 0x7fff0000
    AUDIT_ARCH_X86_64 = 0xc000003e
    X32_SYSCALL_BIT = 0x40000000

    def bpf_stmt(code, k):
        return (k << 32) | code

    def bpf_jump(code, k, jt, jf):
        return (k << 32) | (jf << 24) | (jt << 16) | code
    
    syscall_nums = []
    for name in syscall_names:
        if isinstance(name, str):
            syscall_nums.append(int(getattr(constants, f"SYS_{name}")))
        else:
            syscall_nums.append(name)

    instructions = []
    instructions.append(bpf_stmt(BPF_LD_W_ABS, 4))
    arch_jmp_idx = len(instructions)
    instructions.append(0)
    instructions.append(bpf_stmt(BPF_LD_W_ABS, 0))
    x32_jmp_idx = len(instructions)
    instructions.append(0)

    if mode == "BLACKLIST":
        for sys in syscall_nums:
            instructions.append(bpf_jump(BPF_JMP_JEQ, sys, 0, 0)) 
        allow_idx = len(instructions)
        instructions.append(bpf_stmt(BPF_RET, SECCOMP_RET_ALLOW)) 
        kill_idx = len(instructions)
        instructions.append(bpf_stmt(BPF_RET, SECCOMP_RET_KILL)) 

        instructions[arch_jmp_idx] = bpf_jump(BPF_JMP_JEQ, AUDIT_ARCH_X86_64, 0, kill_idx - arch_jmp_idx - 1)
        instructions[x32_jmp_idx] = bpf_jump(BPF_JMP_JGE, X32_SYSCALL_BIT, kill_idx - x32_jmp_idx - 1, 0)
        
        for i, sys in enumerate(syscall_nums):
            inst_idx = 4 + i
            jt = kill_idx - inst_idx - 1
            instructions[inst_idx] = bpf_jump(BPF_JMP_JEQ, sys, jt, 0)

    elif mode == "WHITELIST":
        for sys in syscall_nums:
            instructions.append(bpf_jump(BPF_JMP_JEQ, sys, 0, 0)) 
        kill_idx = len(instructions)
        instructions.append(bpf_stmt(BPF_RET, SECCOMP_RET_KILL)) 
        allow_idx = len(instructions)
        instructions.append(bpf_stmt(BPF_RET, SECCOMP_RET_ALLOW))
        
        instructions[arch_jmp_idx] = bpf_jump(BPF_JMP_JEQ, AUDIT_ARCH_X86_64, 0, kill_idx - arch_jmp_idx - 1)
        instructions[x32_jmp_idx] = bpf_jump(BPF_JMP_JGE, X32_SYSCALL_BIT, kill_idx - x32_jmp_idx - 1, 0)
        
        for i, sys in enumerate(syscall_nums):
            inst_idx = 4 + i
            jt = allow_idx - inst_idx - 1
            instructions[inst_idx] = bpf_jump(BPF_JMP_JEQ, sys, jt, 0)

    asm_lines = ["/* BPF */"]
    for inst in reversed(instructions):
        asm_lines.append(f"mov rax, {hex(inst)}")
        asm_lines.append(f"push rax")
    
    stack_balance = len(instructions) * 8 + 16
    return "\n".join(asm_lines), len(instructions), stack_balance

def patch_binary():
    print(f"[*] 解析二进制文件: {binary_path}")
    binary = lief.parse(binary_path)
    if not binary: return

    original_oep = binary.header.entrypoint
    is_pie = binary.is_pie
    print(f"[+] 原始 OEP: {hex(original_oep)}")
    print(f"[+] 开启 PIE: {'是' if is_pie else '否'}")

    bpf_payload_asm, bpf_len, stack_balance = generate_dynamic_bpf(CONFIG['MODE'], CONFIG['SYSCALLS'])

    seccomp_asm = f"""
        push rdx
        push rdi
        push rsi

        mov rdi, 38
        mov rsi, 1
        xor rdx, rdx
        xor r10, r10
        xor r8, r8
        mov rax, 157
        syscall

        {bpf_payload_asm}

        mov rdi, rsp
        push rdi 
        mov rax, {bpf_len}
        push rax
        
        mov rdx, rsp
        mov rdi, 22
        mov rsi, 2
        mov rax, 157
        syscall

        test rax, rax
        jz seccomp_success
        
        mov rax, 60
        mov rdi, 1
        syscall

    seccomp_success:
        add rsp, {hex(stack_balance)}

        pop rsi
        pop rdi
        pop rdx
    """
    seccomp_payload = asm(seccomp_asm)
    seccomp_len = len(seccomp_payload)
    lea_len = len(asm("lea rax, [rip]"))

    def get_jump_asm(segment_vaddr):
        if is_pie:
            anchor_offset = seccomp_len + lea_len
            
            return f"""
                lea rax, [rip]
                movabs rbx, {segment_vaddr + anchor_offset}
                sub rax, rbx
                
                movabs rbx, {original_oep}
                add rax, rbx
                jmp rax
            """
        else:
            return f"""
                movabs rax, {original_oep}
                jmp rax
            """

    dummy_jump = get_jump_asm(0x1000)
    exact_total_length = seccomp_len + len(asm(dummy_jump))

    segment = lief.ELF.Segment()
    segment.type = lief.ELF.Segment.TYPE.LOAD
    segment.content = [0x90] * exact_total_length
    segment.add(lief.ELF.Segment.FLAGS.R)
    segment.add(lief.ELF.Segment.FLAGS.X)
    segment.alignment = 0x1000

    added_segment = binary.add(segment)
    new_oep = added_segment.virtual_address
    print(f"[+] 新段起始地址: {hex(new_oep)}")

    real_jump = get_jump_asm(new_oep)
    final_payload = seccomp_payload + asm(real_jump)

    if len(final_payload) < exact_total_length:
        final_payload += b'\x90' * (exact_total_length - len(final_payload))
        
    added_segment.content = list(final_payload)
    binary.header.entrypoint = new_oep
    
    binary.write(output_path)
    os.system(f"chmod +x {output_path}")
    print(f"[+] Patch 完成，已保存为: {output_path}")

if __name__ == "__main__":
    patch_binary()