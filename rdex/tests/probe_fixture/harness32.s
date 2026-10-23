.text
.globl _probe_native_enter
_probe_native_enter:
mov dword ptr [_probe_native_host_sp],esp
pushfd
pop dword ptr [_probe_native_host_flags]
mov dword ptr [_probe_native_host+0],eax
mov dword ptr [_probe_native_host+8],ecx
mov dword ptr [_probe_native_host+16],edx
mov dword ptr [_probe_native_host+24],ebx
mov dword ptr [_probe_native_host+40],ebp
mov dword ptr [_probe_native_host+48],esi
mov dword ptr [_probe_native_host+56],edi
movdqu xmm0,[_probe_native_before+128]
movdqu xmm1,[_probe_native_before+144]
movdqu xmm2,[_probe_native_before+160]
movdqu xmm3,[_probe_native_before+176]
movdqu xmm4,[_probe_native_before+192]
movdqu xmm5,[_probe_native_before+208]
movdqu xmm6,[_probe_native_before+224]
movdqu xmm7,[_probe_native_before+240]
mov esp,dword ptr [_probe_native_before+32]
add esp,4
mov eax,dword ptr [_probe_native_before+0]
mov ecx,dword ptr [_probe_native_before+8]
mov edx,dword ptr [_probe_native_before+16]
mov ebx,dword ptr [_probe_native_before+24]
mov ebp,dword ptr [_probe_native_before+40]
mov esi,dword ptr [_probe_native_before+48]
mov edi,dword ptr [_probe_native_before+56]
push 0x202
popfd
call dword ptr [_probe_native_target]
mov dword ptr [_probe_native_after+0],eax
mov dword ptr [_probe_native_after+8],ecx
mov dword ptr [_probe_native_after+16],edx
mov dword ptr [_probe_native_after+24],ebx
mov dword ptr [_probe_native_after+32],esp
mov dword ptr [_probe_native_after+40],ebp
mov dword ptr [_probe_native_after+48],esi
mov dword ptr [_probe_native_after+56],edi
movdqu [_probe_native_after+128],xmm0
movdqu [_probe_native_after+144],xmm1
movdqu [_probe_native_after+160],xmm2
movdqu [_probe_native_after+176],xmm3
movdqu [_probe_native_after+192],xmm4
movdqu [_probe_native_after+208],xmm5
movdqu [_probe_native_after+224],xmm6
movdqu [_probe_native_after+240],xmm7
mov ebx,dword ptr [_probe_native_host+24]
mov ebp,dword ptr [_probe_native_host+40]
mov esi,dword ptr [_probe_native_host+48]
mov edi,dword ptr [_probe_native_host+56]
mov esp,dword ptr [_probe_native_host_sp]
push dword ptr [_probe_native_host_flags]
popfd
ret
