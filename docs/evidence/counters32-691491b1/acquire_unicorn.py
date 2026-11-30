from pathlib import Path
import sys,json,hashlib,collections
r=Path.cwd().resolve();d=Path(__file__).resolve().parent
sys.path.insert(0,str(r/'remu64/tests/peer_receipt'))
from collect_unicorn_shapes import approved_backend
core='010d85dce84b8f6ffaec3d5420f1b5f7768f859eb831be574c7da23e656ee8f1'
identity,_,_,_=approved_backend(core)
import unicorn as uc
from unicorn import x86_const as x
programs={'full':bytes.fromhex('81e101000100e307bf4e000000eb05bf7a000000'),'short':bytes.fromhex('81e10100010067e307bf4e000000eb05bf7a000000')}
p=json.loads((d/'paired.json').read_bytes());assert {k:v.hex() for k,v in programs.items()}==p['bytes']
rows=[l.split()[1:] for l in (d/'stock-shapes.out').read_text().splitlines() if l.startswith('DRAW ')]
assert len(rows)==640
out=[]
for i,(tag,prog) in enumerate(programs.items()):
 u=uc.Uc(uc.UC_ARCH_X86,uc.UC_MODE_32);base=4096;u.mem_map(base,4096,uc.UC_PROT_READ|uc.UC_PROT_EXEC);u.mem_write(base,prog)
 for draw,row in enumerate(rows[i*320:(i+1)*320]):
  assert row[:2]==[tag,str(draw)];raw=int(row[2])
  for reg,val in [(x.UC_X86_REG_ECX,raw),(x.UC_X86_REG_EDI,0xdeadbeef),(x.UC_X86_REG_EFLAGS,2)]:u.reg_write(reg,val)
  u.emu_start(base,base+len(prog),count=8)
  got=[u.reg_read(x.UC_X86_REG_ECX),u.reg_read(x.UC_X86_REG_EDI),u.reg_read(x.UC_X86_REG_EFLAGS)&0x8c5,u.reg_read(x.UC_X86_REG_EIP)-base]
  assert got==list(map(int,row[3:])),(tag,draw,raw,got,row[3:])
  out.append(' '.join([*row[:3],*map(str,got)]))
data=('\n'.join(out)+'\n').encode();(d/'unicorn-rows.txt').write_bytes(data)
receipt=dict(engine=identity,guest_bits=32,matched=len(rows),receipt_sha256=hashlib.sha256(data).hexdigest(),timed=False);(d/'unicorn.json').write_text(json.dumps(receipt,indent=2));print(json.dumps(receipt))
