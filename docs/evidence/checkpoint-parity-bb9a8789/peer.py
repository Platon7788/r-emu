from pathlib import Path
import sys,hashlib,ctypes as C,os,json,subprocess as sp
if len(sys.argv)!=4:sys.exit('usage: peer.py VERIFIED_SITE PINNED_WHEEL OUTPUT_JSON')
site=Path(sys.argv[1]).resolve();wheel=Path(sys.argv[2]).resolve();dll=site/'unicorn/lib/unicorn.dll'
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
assert sha(dll)=='010d85dce84b8f6ffaec3d5420f1b5f7768f859eb831be574c7da23e656ee8f1'
assert sha(wheel)=='d7107500c64ce5c168fbff6bef9485b5db1350050036f4cea568650cf8bdbdf5'
sys.path.insert(0,str(site))
import unicorn as u
from unicorn import x86_const as x
assert u.uc_version()[2]==0x020104ff and Path(u.__file__).resolve().is_relative_to(site)
k=C.WinDLL('kernel32');k.GetModuleHandleW.argtypes=[C.c_wchar_p];k.GetModuleHandleW.restype=C.c_void_p
k.GetModuleFileNameW.argtypes=[C.c_void_p,C.c_wchar_p,C.c_uint32];name=C.create_unicode_buffer(32768)
h=k.GetModuleHandleW('unicorn.dll');assert h and k.GetModuleFileNameW(h,name,len(name)) and Path(name.value).resolve()==dll.resolve()
IP,DST,SRC=0x3000,0x5ffe,0x6070;seed,add=0xffef1a63,0x10100107;N=100000;mask=0x8d5
code=bytes.fromhex('8b0703068907ffc975f6')
def run():
 eng=u.Uc(u.UC_ARCH_X86,u.UC_MODE_64);eng.mem_map(IP,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
 for page in [0x5000,0x6000]:eng.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
 eng.mem_write(IP,code);eng.mem_write(DST-1,b'\x81'+seed.to_bytes(4,'little')+b'\x7e');eng.mem_write(SRC,add.to_bytes(4,'little'))
 regs=[x.UC_X86_REG_RIP,x.UC_X86_REG_RAX,x.UC_X86_REG_RCX,x.UC_X86_REG_RDI,x.UC_X86_REG_RSI,x.UC_X86_REG_EFLAGS]
 for reg,val in zip(regs,[IP,0,N,DST,SRC,2]):eng.reg_write(reg,val)
 rows=[];total=5*N
 for spent in range(0,total,257):
  slots=min(257,total-spent);eng.emu_start(eng.reg_read(regs[0]),IP+len(code),timeout=0,count=slots)
  row=[eng.reg_read(reg) for reg in regs];row[-1]&=mask
  rows.append([spent+slots,*row,eng.mem_read(DST-1,6).hex(),eng.mem_read(SRC,4).hex()])
 return rows
if __name__=='__main__':
 rows=run();Path(sys.argv[3]).write_text(json.dumps(rows,separators=(',',':')));print('live checkpoints:',len(rows),'last:',rows[-1])
