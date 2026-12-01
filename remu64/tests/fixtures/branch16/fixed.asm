; Only the 47 original fixed instructions. No external address or code input.
.686
.model flat,C
EXTERN before_sp:DWORD, entry_sp:DWORD, site:DWORD
EXTERN flag_in:DWORD, cx_in:DWORD, ax_in:DWORD, si_in:DWORD, di_in:DWORD, stack_top:DWORD
.code
ROW MACRO procname, subject:VARARG
LOCAL insn, missed
procname PROC
    push esi
    push edi
    mov entry_sp,esp
    ; A real frame on the thread stack, not a switch to an artificial stack.
    ; The upper word comes from the original guest input. RET targets are
    ; additionally bound to zero by the C worker before entering this frame.
    push stack_top
    mov before_sp,esp
    mov site,OFFSET insn
    push flag_in
    popfd
    mov ecx,cx_in
    mov eax,ax_in
    mov esi,si_in
    mov edi,di_in
insn:
    db subject
    ; Both paths that would stay in high memory fail the fault-only row.
    ; +4 is the untruncated relative target. Clean up inside this fixed frame.
    jmp SHORT missed
    nop
    nop
missed:
    cld
    mov esp,entry_sp
    pop edi
    pop esi
    ret
procname ENDP
ENDM
ROW br00, 066h, 070h, 004h
ROW br01, 066h, 00Fh, 080h, 004h, 000h
ROW br02, 066h, 071h, 004h
ROW br03, 066h, 00Fh, 081h, 004h, 000h
ROW br04, 066h, 072h, 004h
ROW br05, 066h, 00Fh, 082h, 004h, 000h
ROW br06, 066h, 073h, 004h
ROW br07, 066h, 00Fh, 083h, 004h, 000h
ROW br08, 066h, 074h, 004h
ROW br09, 066h, 00Fh, 084h, 004h, 000h
ROW br10, 066h, 075h, 004h
ROW br11, 066h, 00Fh, 085h, 004h, 000h
ROW br12, 066h, 076h, 004h
ROW br13, 066h, 00Fh, 086h, 004h, 000h
ROW br14, 066h, 077h, 004h
ROW br15, 066h, 00Fh, 087h, 004h, 000h
ROW br16, 066h, 078h, 004h
ROW br17, 066h, 00Fh, 088h, 004h, 000h
ROW br18, 066h, 079h, 004h
ROW br19, 066h, 00Fh, 089h, 004h, 000h
ROW br20, 066h, 07Ah, 004h
ROW br21, 066h, 00Fh, 08Ah, 004h, 000h
ROW br22, 066h, 07Bh, 004h
ROW br23, 066h, 00Fh, 08Bh, 004h, 000h
ROW br24, 066h, 07Ch, 004h
ROW br25, 066h, 00Fh, 08Ch, 004h, 000h
ROW br26, 066h, 07Dh, 004h
ROW br27, 066h, 00Fh, 08Dh, 004h, 000h
ROW br28, 066h, 07Eh, 004h
ROW br29, 066h, 00Fh, 08Eh, 004h, 000h
ROW br30, 066h, 07Fh, 004h
ROW br31, 066h, 00Fh, 08Fh, 004h, 000h
ROW br32, 066h, 0E9h, 004h, 000h
ROW br33, 066h, 0EBh, 004h
ROW br34, 066h, 0E8h, 004h, 000h
ROW br35, 066h, 0FFh, 0E0h
ROW br36, 066h, 0FFh, 0D0h
ROW br37, 066h, 0C3h
ROW br38, 066h, 0C2h, 000h, 000h
ROW br39, 066h, 0E2h, 004h
ROW br40, 066h, 067h, 0E2h, 004h
ROW br41, 066h, 0E1h, 004h
ROW br42, 066h, 067h, 0E1h, 004h
ROW br43, 066h, 0E0h, 004h
ROW br44, 066h, 067h, 0E0h, 004h
ROW br45, 066h, 0E3h, 004h
ROW br46, 066h, 067h, 0E3h, 004h
END
