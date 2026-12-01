.686
.model flat,C
.code
PUBLIC jno_site, jae_site
branch_jno PROC
    cmp DWORD PTR [esp+4],0
    jne jno_of1
    xor eax,eax
    jmp jno_start
jno_of1:
    mov eax,7fffffffh
    add eax,1
jno_start:
jno_site LABEL BYTE
    db 66h,0fh,81h,04h,00h
    xor eax,eax
    ret
    nop
    mov eax,2
    ret
branch_jno ENDP
branch_jae PROC
    cmp DWORD PTR [esp+4],0
    jne jae_cf1
    clc
    jmp jae_start
jae_cf1:
    stc
jae_start:
jae_site LABEL BYTE
    db 66h,0fh,83h,04h,00h
    xor eax,eax
    ret
    nop
    mov eax,2
    ret
branch_jae ENDP
END