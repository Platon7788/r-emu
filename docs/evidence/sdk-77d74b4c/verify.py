"""Verify the CSV from this package's fixed external caller. No subprocess, network or third-party modules."""
import argparse,csv,hashlib,itertools
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parent
def read_rows(p,columns,max_size):
 if p.stat().st_size>max_size:raise ValueError("unexpected CSV size")
 rows=[]
 with p.open(encoding="utf-8-sig",newline="") as stream:
  for n,line in enumerate(csv.reader(stream),1):
   if len(line)!=columns or any(not x.isascii() or not x.isdecimal() or len(x)>20 for x in line):raise ValueError(f"{p.name}: invalid numeric CSV row {n}")
   rows.append(tuple(map(int,line)))
 return rows
def reference():
 p=ROOT/"prefixes.csv"
 if hashlib.sha256(p.read_bytes()).hexdigest()!="0f9fabdd5ca196bff1d1fbbf87c62c5bf796ea714df46a27f6a16affd019061f":raise ValueError("independent reference digest mismatch")
 data=read_rows(p,8,65536); table={t[:3]:t[3:] for t in data}
 if len(table)!=len(data) or set(table)!=set(itertools.product((32,64),range(8),range(1,7))):raise ValueError("incomplete prefix roster")
 return [(mode,seed,mask,i,*table[mode,seed,i]) for mode,seed,mask in itertools.product((32,64),range(8),range(32)) for i in range(1,7) if i==6 or mask & (1<<(i-1))]
def main():
 ap=argparse.ArgumentParser(description=__doc__);ap.add_argument("observed",type=Path);path=ap.parse_args().observed
 expected=reference();got=read_rows(path,9,512000)
 if len(got)!=len(expected):raise ValueError(f"expected {len(expected)} states, got {len(got)}")
 for i,(a,b) in enumerate(zip(expected,got,strict=True)):
  if a!=b:raise ValueError(f"row {i}, (bits, seed, cuts, stop) {a[:4]}: expected {a}, observed {b}")
 print(f"PASS: {len(got)} matching checkpoints across 512 fixed schedules. State comparison only.")
if __name__=="__main__":
 try:main()
 except (OSError,ValueError,csv.Error) as e:print(e,file=sys.stderr);sys.exit(1)
