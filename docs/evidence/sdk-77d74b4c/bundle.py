"""Recheck the observed states and reconstruct the exact source-only companion ZIP."""
import argparse,hashlib,io,json,subprocess,sys,zipfile
from pathlib import Path
ROOT=Path(__file__).resolve().parent
def main():
 ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--zip',type=Path,help='write the checked ZIP to a new file');ns=ap.parse_args()
 receipt=json.loads((ROOT/'receipt.json').read_text(encoding='utf-8'));h=lambda b:hashlib.sha256(b).hexdigest()
 materials={'README.md':'external-README.md','Cargo.toml':'external-Cargo.toml.txt','Cargo.lock':'external-Cargo.lock.txt','src/main.rs':'external.rs.txt','prefixes.csv':'prefixes.csv','verify.py':'verify.py'}
 obs=(ROOT/'observed.csv').read_bytes()
 for arch in ('x86_64-pc-windows-msvc','i686-pc-windows-msvc'):
  if h(obs)!=receipt['consumer'][arch]['output_sha256']:raise ValueError('observed CSV identity')
  materials['observed/'+arch+'.csv']='observed.csv'
 # The binary output was byte-identical across the two recording runs. Store one copy in git.
 subprocess.run([sys.executable,'-IB',str(ROOT/'verify.py'),str(ROOT/'observed.csv')],check=True)
 out=io.BytesIO()
 with zipfile.ZipFile(out,'w') as archive:
  for path,name in sorted(materials.items()):
   info=zipfile.ZipInfo(path);info.create_system=3;info.external_attr=0o100644<<16
   archive.writestr(info,(ROOT/name).read_bytes(),compress_type=zipfile.ZIP_DEFLATED)
 body=out.getvalue();digest=h(body)
 if digest!=receipt['companion_sha256']:raise ValueError('companion archive identity differs')
 if ns.zip is not None:
  with ns.zip.open('xb') as f:f.write(body)
 print('Verified companion ZIP SHA-256:',digest)
if __name__=='__main__':main()
