; Win32 only. Every test subject is compiled into .text. Pointers from the
; request are checked against the worker's private allocation in worker.c.
.386
.model flat, C
extern init_ax:dword, init_cx:dword, init_si:dword, init_di:dword
extern init_flags:dword, site:dword
.code
fixed macro procname, first, second, third
    local subject
    procname proc uses esi edi
        mov site, offset subject
        mov eax, init_ax
        mov ecx, init_cx
        mov esi, init_si
        mov edi, init_di
        pushfd
        push init_flags
        popfd
    subject:
        db first
        ifnb <second>
            db second
        endif
        ifnb <third>
            db third
        endif
        popfd
        ret
    procname endp
endm
family macro id, byteop, wideop
    fixed op&id&bf3, 0f3h, byteop
    fixed op&id&bf2, 0f2h, byteop
    fixed op&id&wf3, 066h, 0f3h, wideop
    fixed op&id&wf2, 066h, 0f2h, wideop
    fixed op&id&df3, 0f3h, wideop
    fixed op&id&df2, 0f2h, wideop
endm
; No operands, memory accesses or recovery path: user-mode CLI/STI must fault.
fixed op_cli, 0fah
fixed op_sti, 0fbh
family movs, 0a4h, 0a5h
family stos, 0aah, 0abh
family lods, 0ach, 0adh
family scas, 0aeh, 0afh
family cmps, 0a6h, 0a7h
; Fixed address-size string instructions, never constructed from a request.
fixed a16_movsb_one, 067h, 0a4h
fixed a16_movsb_rep, 067h, 0f3h, 0a4h
fixed a16_movsd_one, 067h, 0a5h
fixed a16_movsd_rep, 067h, 0f3h, 0a5h
fixed a16_stosb_one, 067h, 0aah
fixed a16_stosb_rep, 067h, 0f3h, 0aah
fixed a16_stosd_one, 067h, 0abh
fixed a16_stosd_rep, 067h, 0f3h, 0abh
fixed a16_lodsb_one, 067h, 0ach
fixed a16_lodsb_rep, 067h, 0f3h, 0ach
fixed a16_lodsd_one, 067h, 0adh
fixed a16_lodsd_rep, 067h, 0f3h, 0adh
fixed a16_scasb_one, 067h, 0aeh
fixed a16_scasb_rep, 067h, 0f3h, 0aeh
fixed a16_scasb_repne, 067h, 0f2h, 0aeh
fixed a16_cmpsb_one, 067h, 0a6h
fixed a16_cmpsb_rep, 067h, 0f3h, 0a6h
fixed a16_cmpsb_repne, 067h, 0f2h, 0a6h
end
