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
        'openat'
    ]
}

binary_path = "./vuln"          
output_path = "./pwn_patched"   
context.arch = 'amd64'          
context.log_level = 'error' 

def generate_dynamic_bpf(mode, syscall_names):
    BPF_LD_W_ABS, BPF_JMP_JEQ, BPF_JMP_JGE, BPF_RET = 0x20, 0x15, 0x35, 0x06
    SECCOMP_RET_KILL, SECCOMP_RET_ALLOW = 0x00000000, 0x7fff0000
    AUDIT_ARCH_X86_64, X32_SYSCALL_BIT = 0xc000003e, 0x40000000 

    def bpf_stmt(code, k): return (k << 32) | code
    def bpf_jump(code, k, jt, jf): return (k << 32) | (jf << 24) | (jt << 16) | code
    
    syscall_nums = [int(getattr(constants, f"SYS_{name}")) if isinstance(name, str) else name for name in syscall_names]
    instructions = [bpf_stmt(BPF_LD_W_ABS, 4), 0, bpf_stmt(BPF_LD_W_ABS, 0), 0]

    if mode == "BLACKLIST":
        for sys in syscall_nums: instructions.append(bpf_jump(BPF_JMP_JEQ, sys, 0, 0)) 
        allow_idx = len(instructions)
        instructions.append(bpf_stmt(BPF_RET, SECCOMP_RET_ALLOW)) 
        kill_idx = len(instructions)
        instructions.append(bpf_stmt(BPF_RET, SECCOMP_RET_KILL)) 

        instructions[1] = bpf_jump(BPF_JMP_JEQ, AUDIT_ARCH_X86_64, 0, kill_idx - 1 - 1)
        instructions[3] = bpf_jump(BPF_JMP_JGE, X32_SYSCALL_BIT, kill_idx - 3 - 1, 0)
        for i, sys in enumerate(syscall_nums):
            instructions[4 + i] = bpf_jump(BPF_JMP_JEQ, sys, kill_idx - (4 + i) - 1, 0)

    asm_lines = ["/* BPF */"]
    for inst in reversed(instructions):
        asm_lines.extend([f"mov rax, {hex(inst)}", "push rax"])
    return "\n".join(asm_lines), len(instructions), len(instructions) * 8 + 16

def build_jump_asm(source_rip_addr, target_oep_addr, is_pie):
    if is_pie:
        distance = target_oep_addr - source_rip_addr
        if distance < 0:
            return f"lea rax, [rip]\nmovabs r11, {abs(distance)}\nsub rax, r11\njmp rax"
        else:
            return f"lea rax, [rip]\nmovabs r11, {distance}\nadd rax, r11\njmp rax"
    else:
        return f"movabs r11, {target_oep_addr}\njmp r11"

def patch_binary():
    print(f"[*] 正在分析: {binary_path}")
    binary = lief.parse(binary_path)
    if not binary: return

    original_oep = binary.header.entrypoint
    is_pie = binary.is_pie
    print(f"[+] 原始 OEP: {hex(original_oep)} | 保护机制: {'PIE 开启' if is_pie else '静态/No-PIE'}")

    bpf_payload_asm, bpf_len, stack_balance = generate_dynamic_bpf(CONFIG['MODE'], CONFIG['SYSCALLS'])
    
    # 构建前半段基础环境与沙箱
    seccomp_asm = f"""
        .byte 0xf3, 0x0f, 0x1e, 0xfa
        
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
    
    dummy_jump_code = build_jump_asm(0x1000, 0x2000, is_pie)
    exact_required_size = len(seccomp_payload) + len(asm(dummy_jump_code))

    eh_frame = binary.get_section(".eh_frame")
    if eh_frame and eh_frame.size >= exact_required_size:
        print(f"[+] 利用 .eh_frame ({exact_required_size} / {eh_frame.size} 字节)")
        
        for seg in binary.segments:
            if seg.type == lief.ELF.Segment.TYPE.LOAD and seg.virtual_address <= eh_frame.virtual_address and (seg.virtual_address + seg.physical_size) >= (eh_frame.virtual_address + eh_frame.size):
                seg.add(lief.ELF.Segment.FLAGS.X)
                break
                
        new_oep = eh_frame.virtual_address
        current_rip = new_oep + len(seccomp_payload) + 7
        
        real_jump_asm = build_jump_asm(current_rip, original_oep, is_pie)
        final_payload = seccomp_payload + asm(real_jump_asm)
        
        eh_frame.content = list(final_payload) + [0x90] * (eh_frame.size - len(final_payload))
        binary.header.entrypoint = new_oep
        
        binary.write(output_path)
        os.system(f"chmod +x {output_path}")
        print(f"[+] Patch 完成，已输出至: {output_path}")
        return

    print(f"[-] .eh_frame 空间不足。尝试 PT_NOTE 转换")
    
    note_seg = next((s for s in binary.segments if s.type == lief.ELF.Segment.TYPE.NOTE), None)
    if not note_seg:
        print("[-] 该 ELF 没有 PT_NOTE 段，无法处理")
        return

    note_seg.type = lief.ELF.Segment.TYPE.LOAD
    note_seg.add(lief.ELF.Segment.FLAGS.R)
    note_seg.add(lief.ELF.Segment.FLAGS.X)
    note_seg.alignment = 0x1000
    
    # 强制 LIEF 进行内存排布计算
    dummy_payload = seccomp_payload + b'\x90' * len(asm(dummy_jump_code))
    note_seg.content = list(dummy_payload)
    
    tmp_path = output_path + ".tmp"
    binary.write(tmp_path)
    
    bin_real = lief.parse(tmp_path)
    target_seg = next((s for s in bin_real.segments if s.type == lief.ELF.Segment.TYPE.LOAD and bytes(s.content).startswith(seccomp_payload[:20])), None)
    
    if not target_seg:
        print("[-] LIEF 影子重定位失败")
        os.remove(tmp_path)
        return

    new_oep = target_seg.virtual_address
    print(f"[+] PT_NOTE 转换完成，LIEF 基址: {hex(new_oep)}")
    
    current_rip = new_oep + len(seccomp_payload) + 7
    real_jump_asm = build_jump_asm(current_rip, original_oep, is_pie)
    final_payload = seccomp_payload + asm(real_jump_asm)
    
    if len(final_payload) < len(dummy_payload):
        final_payload += b'\x90' * (len(dummy_payload) - len(final_payload))
    
    target_seg.content = list(final_payload)
    bin_real.header.entrypoint = new_oep
    bin_real.write(output_path)
    os.remove(tmp_path)
    
    os.system(f"chmod +x {output_path}")
    print(f"[+] Patch 完成，已输出至: {output_path}")

if __name__ == "__main__":
    patch_binary()