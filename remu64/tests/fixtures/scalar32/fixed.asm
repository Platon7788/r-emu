.686
.model flat,C
EXTERN in_ax:DWORD, in_cx:DWORD, in_si:DWORD, in_di:DWORD, in_fl:DWORD
EXTERN out_ax:DWORD, out_cx:DWORD, out_si:DWORD, out_di:DWORD, out_fl:DWORD
EXTERN site:DWORD, after_pc:DWORD, before_sp:DWORD, after_sp:DWORD
.code
; Three immutable, register-only subjects. Each runs in a normal x86 thread.
; No segment selector, instruction, target address or stack pointer is input.
SCALAR MACRO name, encoding:VARARG
LOCAL insn,fallthrough
name PROC
    pushfd
    push esi
    push edi
    mov before_sp,esp
    mov site,OFFSET insn
    push in_fl
    popfd
    mov eax,in_ax
    mov ecx,in_cx
    mov esi,in_si
    mov edi,in_di
insn:
    db encoding
fallthrough:
    mov after_pc,OFFSET fallthrough
    mov after_sp,esp
    mov out_ax,eax
    mov out_cx,ecx
    mov out_si,esi
    mov out_di,edi
    pushfd
    pop out_fl
    pop edi
    pop esi
    popfd
    ret
name ENDP
ENDM
SCALAR fixed_into, 0ceh
SCALAR fixed_lea32, 064h,08dh,046h,008h
SCALAR fixed_lea16, 064h,067h,08dh,044h,008h
END