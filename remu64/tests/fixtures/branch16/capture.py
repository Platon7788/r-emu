"""Print fixed Win32 observations as SDK replay rows (build worker.c and fixed.asm first)."""
import struct
import subprocess
import sys
from threading import Timer

MAGIC = 0x32504552
SP = 0xc00
# Bits that force the corresponding condition true, and bits that must stay clear.
CC = ((0x800,0),(0,0x800),(1,0),(0,1),(64,0),(0,64),(1,0),(0,65),
      (128,0),(0,128),(4,0),(0,4),(128,0x800),(0,0x880),(64,0),(0,0x8c0))
def frames(base):
    for op in range(47):
        for v in range(3):
            ax = 0 if op in (35,36) else (0x12345678,0xffffffff,0)[v]
            cx = (2,0xffff0002,0x80000002)[v]
            if op==45: cx=0
            if op==46: cx &= ~65535
            set_,clear=CC[op//2] if op<32 else (64,0) if op in (41,42) else (0,64) if op in (43,44) else (0,0)
            flags=((0x202,0x6d7,0xed7)[v] | set_) & ~clear
            page=bytearray([0xa5]*4096)
            if op in (37,38):page[SP:SP+2]=bytes(2)
            tag=struct.pack('<9I',MAGIC,op*3+v,base,op,ax,cx,0,0,flags)
            yield tag+page,(op,v,ax,cx,flags,page)

def main(exe):
    with subprocess.Popen([exe],stdin=subprocess.PIPE,stdout=subprocess.PIPE) as p:
        watchdog=Timer(30,p.kill)
        watchdog.start()
        try:
            hello=p.stdout.read(16)
            magic,base,proc,native=struct.unpack('<4I',hello)
            assert (magic,proc,native)==(MAGIC,0x14c,0x8664)
            rows=list(frames(base))
            out,_=p.communicate(b''.join(frame for frame,_ in rows),timeout=30)
        except BaseException:
            p.kill()
            p.wait()
            raise
        finally:
            watchdog.cancel()
            watchdog.join()
        assert p.returncode==0
    size=64+4096+20
    assert len(out)==len(rows)*size+8 and struct.unpack('<2I',out[-8:])==(MAGIC,len(rows))
    for k,(_,data) in enumerate(rows):
        op,v,ax,cx,flags,page=data
        row=out[k*size:(k+1)*size]
        r=struct.unpack('<16I',row[:64])
        ip,n,delta=struct.unpack_from('<IIi',row,4160)
        code=row[4172:4172+n]
        observed=row[64:4160]
        assert r[:3]==(MAGIC,k,op) and 2<=n<=5
        assert r[3]==r[4]==r[7]<65536 and r[5:7]==(0xc0000005,8)
        assert observed[:SP-2]==page[:SP-2] and observed[SP:]==page[SP:]
        word=int.from_bytes(observed[SP-2:SP],'little')
        print(op,v,code.hex(),ip,ax,cx,flags,r[6],r[7],r[3],r[8],r[9],r[12],delta,word)

if __name__=='__main__':main(sys.argv[1])
