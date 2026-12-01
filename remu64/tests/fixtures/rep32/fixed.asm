; Win32 only. Every test subject is compiled into .text. Pointers from the
; request are checked against the worker's private allocation in worker.c.
.686
.xmm
.model flat, C
extern init_ax:dword, init_cx:dword, init_si:dword, init_di:dword
extern init_flags:dword, site:dword
extern operand_base:dword, operand_sp:dword, sequence_start:dword, init_vec:byte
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
; Fixed operands, actual fault label and full sequence independently observed.
one macro symbol, b0,b1,b2,b3,b4,masksetup
    local fault_here, sequence
    symbol proc uses ebp ebx esi edi
        mov ebx,operand_base
        mov ebp,ebx
        mov edi,init_di
        mov esi,init_si
        mov eax,init_ax
        mov ecx,init_cx
        movups xmm0,xmmword ptr init_vec
        movups xmm1,xmmword ptr init_vec+16
        pushfd
        push init_flags
        popfd
        mov site,offset fault_here
        mov sequence_start,offset sequence
        mov operand_sp,esp
    sequence:
        ifnb <masksetup>
            pcmpeqb xmm1,xmm1
        endif
    fault_here:
        db b0,b1
        ifnb <b2>
            db b2
        endif
        ifnb <b3>
            db b3
        endif
        ifnb <b4>
            db b4
        endif
        mov esp,operand_sp
        popfd
        ret
    symbol endp
endm
one loadxlat,067h,0d7h
one loadbx,067h,08bh,007h
one storebp,067h,089h,046h,010h
one pushbxsi,067h,0ffh,030h
one storemask,067h,066h,00fh,0f7h,0c1h,yes
end
