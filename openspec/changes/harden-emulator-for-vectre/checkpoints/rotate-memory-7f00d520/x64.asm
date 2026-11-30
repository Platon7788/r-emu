.code
rotate PROC
    mov eax,ecx
    mov cl,r8b
    cmp eax,1
    je right_byte
    cmp eax,2
    je left_word
    cmp eax,3
    je right_word
    clc
    rcl byte ptr [rdx],cl
    ret
right_byte:
    clc
    rcr byte ptr [rdx],cl
    ret
left_word:
    clc
    rcl word ptr [rdx],cl
    ret
right_word:
    clc
    rcr word ptr [rdx],cl
    ret
rotate ENDP
END
