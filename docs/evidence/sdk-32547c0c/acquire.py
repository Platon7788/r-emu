"""Independent mathematical and live-peer checks for the fixed cross-page arithmetic program; no timings."""
from pathlib import Path
import os,sys,json,hashlib,csv,io
r=Path.cwd().resolve();d=Path(__file__).resolve().parent
sys.path.insert(0,str(r/'remu64/tests/peer_receipt'))
from collect_unicorn_shapes import approved_backend
CORE="010d85dce84b8f6ffaec3d5420f1b5f7768f859eb831be574c7da23e656ee8f1"
BASE=0x1fff; MASK=0xffffffff;STATUS=0x8d5
SEEDS=[(0,0),(MASK,MASK),(0x7fffffff,0x80000000),(0x80000000,0x7fffffff),(15,255),(255,16),(0x12345678,0xdb975310),(0xfffffffe,1)]
CODE=bytes.fromhex('83 c0 01 83 d1 00 83 e8 01 83 d9 00 ff c0 ff c9')
def signed(x):return (x & 0x7fffffff)-(x & 0x80000000)
def arithmetic(x,y,carry,subtract):
 x &= MASK
 total=x-y-carry if subtract else x+y+carry
 signed_total=signed(x)-signed(y)-carry if subtract else signed(x)+signed(y)+carry
 nib=(x&15)-(y&15)-carry if subtract else (x&15)+(y&15)+carry
 q=total&MASK
 flags=int(total<0 or total>MASK) | (int((q&255).bit_count()%2==0)<<2) | (int(not 0<=nib<16)<<4) | (int(q==0)<<6) | ((q>>31)<<7) | (int(not -(1<<31)<=signed_total<(1<<31))<<11)
 return q,flags
def oracle():
 rows=[]
 for bits in [32,64]:
  hi=(0xd00dbeef<<32) if bits==64 else 0
  for k,(a,c) in enumerate(SEEDS):
   a|=hi;c|=hi;ip=BASE;f=k%2
   for i in range(6):
    cf=f&1;dest_a=(i in (0,2,4));sub=(i in (2,3,5))
    q,f=arithmetic(a if dest_a else c,0 if i in (1,3) else 1,cf if i in (1,3) else 0,sub)
    if i>=4:f=f&~1|cf
    if dest_a:a=q
    else:c=q
    ip+=2 if i>=4 else 3
    rows.append((bits,k,'step',i+1,ip,a,c,hi|0x2468ace0,f))
   rows.append((bits,k,'all',6,ip,a,c,hi|0x2468ace0,f))
 return rows
def peer():
 identity,_,_,_=approved_backend(CORE)
 import unicorn as u
 from unicorn import x86_const as x
 rows=[]
 for bits in [32,64]:
  hi=(0xd00dbeef<<32) if bits==64 else 0
  ra,rc,rb,pc=(x.UC_X86_REG_RAX,x.UC_X86_REG_RCX,x.UC_X86_REG_RBX,x.UC_X86_REG_RIP) if bits==64 else (x.UC_X86_REG_EAX,x.UC_X86_REG_ECX,x.UC_X86_REG_EBX,x.UC_X86_REG_EIP)
  for k,(a,c) in enumerate(SEEDS):
   for sliced in [True,False]:
    uc=u.Uc(u.UC_ARCH_X86,u.UC_MODE_64 if bits==64 else u.UC_MODE_32)
    for addr in [0x1000,0x2000]:uc.mem_map(addr,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    uc.mem_write(BASE,CODE)
    for reg,val in [(ra,hi|a),(rc,hi|c),(rb,hi|0x2468ace0),(x.UC_X86_REG_EFLAGS,2|k%2)]:uc.reg_write(reg,val)
    ip=BASE
    for i in range(6 if sliced else 1):
     uc.emu_start(ip,0,timeout=0,count=1 if sliced else 6);ip=uc.reg_read(pc)
     rows.append((bits,k,'step' if sliced else 'all',i+1 if sliced else 6,ip,uc.reg_read(ra),uc.reg_read(rc),uc.reg_read(rb),uc.reg_read(x.UC_X86_REG_EFLAGS)&STATUS))
 return identity,rows
def same(ex,actual):
 if len(ex)!=len(actual):raise ValueError(f'rows expected {len(ex)}, observed {len(actual)}')
 for i,(a,b) in enumerate(zip(ex,actual)):
  if a!=b:raise ValueError(f'row {i} {a[:4]} expected {a}, observed {b}')
def from_csv(p):
 return [tuple(x if j==2 else int(x) for j,x in enumerate(row)) for row in csv.reader(p.read_text(encoding='utf-8-sig').splitlines())]
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
if __name__=='__main__':
 ex=oracle();identity,rows=peer();p=d/'peer-rows.csv';p.write_bytes(('\n'.join(','.join(map(str,x)) for x in rows)+'\n').encode())
 same(ex,rows);out={}
 for abi in ['x86_64-pc-windows-msvc','i686-pc-windows-msvc']:
  f=d/f'ext-{abi}.csv';a=from_csv(f);same(ex,a);same(rows,a);out[abi]=digest(f)
 bad=rows.copy();bad[4]=(*bad[4][:-1],bad[4][-1]^1)
 try:same(ex,bad)
 except ValueError as error:assert str(error).startswith('row 4 ');negative=str(error)
 else:raise AssertionError('accepted changed carry')
 try:same(ex,rows[:-1])
 except ValueError as error:assert 'expected 112, observed 111' in str(error)
 else:raise AssertionError('accepted missing row')
 meta=json.loads((d/'ext-meta.json').read_bytes());assert all(Path(x['manifest_path']).resolve().is_relative_to(d/'consumer/engine-kit') for x in meta['packages'] if x['name']!='independent-remu-host')
 result=dict(peer=identity,peer_csv_sha256=digest(p),guest_bytes=CODE.hex(),base=BASE,status_mask=hex(STATUS),states_per_implementation=len(ex),implementations=['Unicorn Win64',*out],remu_csv_sha256=out,negative_control=negative,missing_last='rejected',timed=False)
 (d/'three-way.json').write_text(json.dumps(result,indent=2));print(json.dumps(result))
