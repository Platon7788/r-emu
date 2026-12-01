from pathlib import Path
import json,sys,hashlib
class Reject(ValueError):pass
def check(ok,why):
 if not ok:raise Reject(why)
def model():
 dst=0xffef1a63;src=0x10100107;rcx=100000;rax=0;flags=0;ip=0x3000
 masks=0xffffffff;out=[]
 def szp(n):return (0x80 if n>>31 else 0)|(0x40 if n==0 else 0)|(4 if (n&255).bit_count()%2==0 else 0)
 for n in range(1,500001):
  if ip==0x3000:rax=dst;ip+=2
  elif ip==0x3002:
   v=rax+src;nextval=v&masks;flags=szp(nextval)|int(v>masks)|((rax^src^nextval)&16)|(0x800 if ((rax^nextval)&(src^nextval))>>31 else 0);rax=nextval;ip+=2
  elif ip==0x3004:dst=rax;ip+=2
  elif ip==0x3006:
   v=(rcx-1)&masks;flags=(flags&1)|szp(v)|(16 if rcx%16==0 else 0)|(0x800 if rcx==0x80000000 else 0);rcx=v;ip+=2
  elif ip==0x3008:ip=0x3000 if rcx else 0x300a
  else:raise Reject('arithmetic model escaped')
  if n%257==0 or n==500000:out.append([n,ip,rax,rcx,0x5ffe,0x6070,flags,'81'+dst.to_bytes(4,'little').hex()+'7e',src.to_bytes(4,'little').hex()])
 return out
lanes=['owned','cow-a','cow-b','cow-retry'];fields=['retired','rip','rax','rcx','rdi','rsi','defined_flags','guarded_destination','source']
def compare(ref,actual,tag):
 check(len(ref)==len(actual),tag+' count')
 for i,(a,b) in enumerate(zip(ref,actual,strict=True)):
  check(len(b)==len(a)==len(fields),tag+' fields')
  for j,(x,y) in enumerate(zip(a,b)):
   if x!=y:raise Reject(f'{tag} checkpoint {i+1}, instruction {a[0]}: {fields[j]} expected {x!r}, observed {y!r}')
def read(s):
 out={k:[] for k in lanes};order=[]
 for line in s.splitlines():
  tag,*vs=line.split(',');check(tag in out and len(vs)==9,'unknown or partial row')
  if not order or order[-1]!=tag:order.append(tag)
  out[tag].append([*map(int,vs[:7]),*vs[7:]])
 check(order==lanes,'missing, duplicated or reordered lane');return out
def controls(ref):
 import copy
 bad=[]
 for j in range(len(fields)):
  m=copy.deepcopy(ref);old=m[777][j];m[777][j]=old^1 if isinstance(old,int) else ('00' if old[:2]!='00' else '01')+old[2:]
  try:compare(ref,m,'mutant')
  except Reject as e:check(fields[j] in str(e),'wrong mismatch');bad.append(str(e))
  else:raise Reject('undetected '+fields[j])
 try:compare(ref,ref[:-1],'short')
 except Reject as e:bad.append(str(e))
 else:raise Reject('accepted short run')
 return bad
if __name__=='__main__':
 import zipfile
 try:
  root=Path(sys.argv[1]) if len(sys.argv)>1 else Path(__file__).resolve().parent
  receipt=json.loads((root/'receipt.json').read_bytes());zpath=root/'captures.zip'
  hash_bytes=lambda b:hashlib.sha256(b).hexdigest()
  for f,h in receipt['file_hashes'].items():check(hash_bytes((root/f).read_bytes())==h,f+' identity')
  if len(sys.argv)==4:
   peer=json.loads(Path(sys.argv[2]).read_bytes());remu=read(Path(sys.argv[3]).read_text())
  elif len(sys.argv)<=2:
   check(hash_bytes(zpath.read_bytes())==receipt['capture_zip_sha256'],'compressed capture identity')
   with zipfile.ZipFile(zpath) as z:
    check(sorted(z.namelist())==['peer.json','remu.csv'],'archive member list')
    pb,rb=z.read('peer.json'),z.read('remu.csv');check(hash_bytes(pb)==receipt['peer'] and hash_bytes(rb)==receipt['remu'],'native output identity')
    peer=json.loads(pb);remu=read(rb.decode())
  else:raise Reject('usage: verify.py [fixture_directory [fresh_peer_json fresh_remu_csv]]')
  ref=model();check(len(ref)==1946,'reference length');compare(ref,peer,'Unicorn')
  for tag in lanes:compare(peer,remu[tag],tag)
  check(len(controls(ref))==10,'comparator controls')
  print('Unicorn + arithmetic reference: 1946 checkpoints; Remu64: 4 x 1946 matched; comparator controls: 10 rejected. No timing claim.')
 except (OSError,ValueError,KeyError,zipfile.BadZipFile) as e:sys.exit(str(e))
