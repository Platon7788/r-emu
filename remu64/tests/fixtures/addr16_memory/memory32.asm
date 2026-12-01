; Closed Win32 probe, five subjects in ordinary .text (never dynamic code).
.686
.xmm
.model flat,C
extern startwide:dword,axseed:dword
extern faultsite:dword,entrysp:dword
.code
one macro symbol, b0,b1,b2,b3,b4,masksetup
    local site
    symbol proc uses ebp ebx esi edi
        mov ebx,startwide
        mov ebp,ebx
        mov edi,ebx
        xor esi,esi
        mov eax,axseed
        mov faultsite,offset site
        mov entrysp,esp
        ifnb <masksetup>
            pcmpeqb xmm1,xmm1
        endif
    site:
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
        ret
    symbol endp
endm
one loadxlat,067h,0d7h
one loadbx,067h,08bh,007h
one storebp,067h,089h,046h,010h
one pushbxsi,067h,0ffh,030h
one storemask,067h,066h,00fh,0f7h,0c1h,yes
end
