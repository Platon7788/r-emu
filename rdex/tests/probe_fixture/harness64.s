.text
.globl probe_native_enter
probe_native_enter:
mov [rip+probe_native_host_sp],rsp
pushfq
pop qword ptr [rip+probe_native_host_flags]
mov qword ptr [rip+probe_native_host+0],rax
mov qword ptr [rip+probe_native_host+8],rcx
mov qword ptr [rip+probe_native_host+16],rdx
mov qword ptr [rip+probe_native_host+24],rbx
mov qword ptr [rip+probe_native_host+40],rbp
mov qword ptr [rip+probe_native_host+48],rsi
mov qword ptr [rip+probe_native_host+56],rdi
mov qword ptr [rip+probe_native_host+64],r8
mov qword ptr [rip+probe_native_host+72],r9
mov qword ptr [rip+probe_native_host+80],r10
mov qword ptr [rip+probe_native_host+88],r11
mov qword ptr [rip+probe_native_host+96],r12
mov qword ptr [rip+probe_native_host+104],r13
mov qword ptr [rip+probe_native_host+112],r14
mov qword ptr [rip+probe_native_host+120],r15
movdqu [rip+probe_native_host+224],xmm6
movdqu [rip+probe_native_host+240],xmm7
movdqu [rip+probe_native_host+256],xmm8
movdqu [rip+probe_native_host+272],xmm9
movdqu [rip+probe_native_host+288],xmm10
movdqu [rip+probe_native_host+304],xmm11
movdqu [rip+probe_native_host+320],xmm12
movdqu [rip+probe_native_host+336],xmm13
movdqu [rip+probe_native_host+352],xmm14
movdqu [rip+probe_native_host+368],xmm15
movdqu xmm0,[rip+probe_native_before+128]
movdqu xmm1,[rip+probe_native_before+144]
movdqu xmm2,[rip+probe_native_before+160]
movdqu xmm3,[rip+probe_native_before+176]
movdqu xmm4,[rip+probe_native_before+192]
movdqu xmm5,[rip+probe_native_before+208]
movdqu xmm6,[rip+probe_native_before+224]
movdqu xmm7,[rip+probe_native_before+240]
movdqu xmm8,[rip+probe_native_before+256]
movdqu xmm9,[rip+probe_native_before+272]
movdqu xmm10,[rip+probe_native_before+288]
movdqu xmm11,[rip+probe_native_before+304]
movdqu xmm12,[rip+probe_native_before+320]
movdqu xmm13,[rip+probe_native_before+336]
movdqu xmm14,[rip+probe_native_before+352]
movdqu xmm15,[rip+probe_native_before+368]
mov rsp,qword ptr [rip+probe_native_before+32]
add rsp,8
mov rax,qword ptr [rip+probe_native_before+0]
mov rcx,qword ptr [rip+probe_native_before+8]
mov rdx,qword ptr [rip+probe_native_before+16]
mov rbx,qword ptr [rip+probe_native_before+24]
mov rbp,qword ptr [rip+probe_native_before+40]
mov rsi,qword ptr [rip+probe_native_before+48]
mov rdi,qword ptr [rip+probe_native_before+56]
mov r8,qword ptr [rip+probe_native_before+64]
mov r9,qword ptr [rip+probe_native_before+72]
mov r10,qword ptr [rip+probe_native_before+80]
mov r11,qword ptr [rip+probe_native_before+88]
mov r12,qword ptr [rip+probe_native_before+96]
mov r13,qword ptr [rip+probe_native_before+104]
mov r14,qword ptr [rip+probe_native_before+112]
mov r15,qword ptr [rip+probe_native_before+120]
push 0x202
popfq
call qword ptr [rip+probe_native_target]
mov qword ptr [rip+probe_native_after+0],rax
mov qword ptr [rip+probe_native_after+8],rcx
mov qword ptr [rip+probe_native_after+16],rdx
mov qword ptr [rip+probe_native_after+24],rbx
mov qword ptr [rip+probe_native_after+32],rsp
mov qword ptr [rip+probe_native_after+40],rbp
mov qword ptr [rip+probe_native_after+48],rsi
mov qword ptr [rip+probe_native_after+56],rdi
mov qword ptr [rip+probe_native_after+64],r8
mov qword ptr [rip+probe_native_after+72],r9
mov qword ptr [rip+probe_native_after+80],r10
mov qword ptr [rip+probe_native_after+88],r11
mov qword ptr [rip+probe_native_after+96],r12
mov qword ptr [rip+probe_native_after+104],r13
mov qword ptr [rip+probe_native_after+112],r14
mov qword ptr [rip+probe_native_after+120],r15
movdqu [rip+probe_native_after+128],xmm0
movdqu [rip+probe_native_after+144],xmm1
movdqu [rip+probe_native_after+160],xmm2
movdqu [rip+probe_native_after+176],xmm3
movdqu [rip+probe_native_after+192],xmm4
movdqu [rip+probe_native_after+208],xmm5
movdqu [rip+probe_native_after+224],xmm6
movdqu [rip+probe_native_after+240],xmm7
movdqu [rip+probe_native_after+256],xmm8
movdqu [rip+probe_native_after+272],xmm9
movdqu [rip+probe_native_after+288],xmm10
movdqu [rip+probe_native_after+304],xmm11
movdqu [rip+probe_native_after+320],xmm12
movdqu [rip+probe_native_after+336],xmm13
movdqu [rip+probe_native_after+352],xmm14
movdqu [rip+probe_native_after+368],xmm15
movdqu xmm6,[rip+probe_native_host+224]
movdqu xmm7,[rip+probe_native_host+240]
movdqu xmm8,[rip+probe_native_host+256]
movdqu xmm9,[rip+probe_native_host+272]
movdqu xmm10,[rip+probe_native_host+288]
movdqu xmm11,[rip+probe_native_host+304]
movdqu xmm12,[rip+probe_native_host+320]
movdqu xmm13,[rip+probe_native_host+336]
movdqu xmm14,[rip+probe_native_host+352]
movdqu xmm15,[rip+probe_native_host+368]
mov rbx,qword ptr [rip+probe_native_host+24]
mov rbp,qword ptr [rip+probe_native_host+40]
mov rsi,qword ptr [rip+probe_native_host+48]
mov rdi,qword ptr [rip+probe_native_host+56]
mov r12,qword ptr [rip+probe_native_host+96]
mov r13,qword ptr [rip+probe_native_host+104]
mov r14,qword ptr [rip+probe_native_host+112]
mov r15,qword ptr [rip+probe_native_host+120]
mov rsp,qword ptr [rip+probe_native_host_sp]
push qword ptr [rip+probe_native_host_flags]
popfq
ret
