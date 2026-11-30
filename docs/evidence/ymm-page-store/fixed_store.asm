; Fixed x64 Windows fixture. Only the second instruction can satisfy the filter.
.code
public fixed_write_ip
fixed_store proc
    vmovdqu ymm0, ymmword ptr [rdx]
fixed_write_ip label byte
    vmovdqu ymmword ptr [rcx], ymm0
    vzeroupper
    ret
fixed_store endp
end
