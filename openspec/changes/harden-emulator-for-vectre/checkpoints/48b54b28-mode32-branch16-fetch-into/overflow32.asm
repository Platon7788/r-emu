.686
.model flat,C
EXTERN entry_sp:DWORD, entry_ax:DWORD, after_ax:DWORD, fl:DWORD, delta:DWORD
.code
PUBLIC subject
overflow_fixed PROC
    mov entry_sp,esp
    mov eax,7fffffffh
    add eax,[esp+4]
    mov entry_ax,eax
subject LABEL BYTE
    db 0ceh
    mov after_ax,eax
    pushfd
    pop eax
    mov fl,eax
    mov eax,esp
    sub eax,entry_sp
    mov delta,eax
    ret
overflow_fixed ENDP
END