"""Verify the shipped raw comparison. Does not run or time an emulator."""
from pathlib import Path
import hashlib,json,math,statistics,sys

def require(condition,message):
    if not condition: raise ValueError(message)

def verify(root):
    ref=json.loads((root/'receipt.json').read_bytes())
    sha=lambda data:hashlib.sha256(data).hexdigest()
    require(sha((root/'client.rs.txt').read_bytes())==ref['client'],'client identity')
    raw=(root/'native-runs.jsonl').read_bytes()
    require(sha(raw)==ref['native_capture_sha256'],'native capture identity')
    runs=[json.loads(line) for line in raw.splitlines()]
    names=['cross-page','traced-common','traced-chunks-257']
    require(len(runs)==60,'incomplete paired population')
    deltas={k:[] for k in names};dense=0
    for i in range(30):
        order=('historical','current') if i%2==0 else ('current','historical')
        pair={};ok=True
        for row,tag in zip(runs[2*i:2*i+2],order,strict=True):
            require(row['run']==f'pair-{i:02}-{tag}' and row['exit']==0,'native ordering or exit')
            require(sha(row['stdout'].encode('utf-8'))==row['sha256'],'native output digest')
            lines=row['stdout'].splitlines()
            require(len(lines)==18,'missing pass')
            times={k:[] for k in names}
            for ix,line in enumerate(lines):
                rd,lane,insns,time=line.split(',');j=ix//3;expected=names[(j+ix%3)%3]
                require(int(rd)==j and lane==expected and insns=='500000' and str(int(time))==time and int(time)>0,'invalid sample row')
                if j: times[lane].append(int(time))
            ok=ok and all(sum(x<=min(v)*1.05 for x in v)>=3 for v in times.values())
            pair[tag]={k:statistics.median(v) for k,v in times.items()}
        dense+=int(ok)
        for k in names:deltas[k].append(100*(pair['current'][k]/pair['historical'][k]-1))
    require(dense==ref['dense_pairs'] and dense==30,'repeatability')
    for k in names:
        require(math.isclose(statistics.median(deltas[k]),ref['median_pct'][k],abs_tol=1e-10),'median '+k)
        require(math.isclose(sorted(deltas[k])[28],ref['p95_pct'][k],abs_tol=1e-10),'p95 '+k)
    print(f'{dense}/30 repeatable pairs; elapsed-time change: '+', '.join(f'{k} {statistics.median(v):+.2f}%' for k,v in deltas.items()))

if __name__=='__main__':
    try:verify(Path(sys.argv[1]) if len(sys.argv)>1 else Path(__file__).parent)
    except (OSError,ValueError,KeyError) as e:sys.exit(str(e))

