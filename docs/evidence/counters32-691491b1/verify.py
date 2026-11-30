"""Offline validation of recorded counter projections. No recorded code is run."""
from pathlib import Path
import collections, gzip, hashlib, json
HERE=Path(__file__).resolve().parent
def check(root=HERE):
    meta=json.loads((root/'receipt.json').read_bytes()); witness=meta['retained_native']; peer=meta['retained_peer']
    def lines(name, digest):
        data=gzip.decompress((root/(name+'.txt.gz')).read_bytes())
        if hashlib.sha256(data).hexdigest()!=digest:raise ValueError('digest: '+name)
        return [s.split() for s in data.decode('ascii').splitlines()]
    inputs=lines('inputs',witness['input_sha256']); native=lines('native',witness['native_sha256'])
    remu=lines('remu',meta['remu_sha256']); unicorn=lines('unicorn',peer['receipt_sha256'])
    if [len(t) for t in [inputs,native,remu,unicorn]] != [640]*4:raise ValueError('incomplete draw roster')
    counts=collections.Counter()
    for index,(inp,nat,rm,un) in enumerate(zip(inputs,native,remu,unicorn,strict=True)):
        form='full' if index<320 else 'short'; draw=index%320
        if inp[:2]!=[form,str(draw)] or len(inp)!=3:raise ValueError('input identity')
        raw=int(inp[2]);cx=raw&0x10001
        if not 0<=raw<=0xffffffff:raise ValueError('input wider than ECX')
        taken=(cx==0) if form=='full' else ((cx&0xffff)==0)
        flags=64*(cx==0)+4*((cx&0xff).bit_count()%2==0)
        expect=inp+[str(cx),str(122 if taken else 78),str(flags)]
        if nat!=expect or rm!=expect+[str(20 if form=='full' else 21)] or un!=rm:
            raise ValueError(f'wrong architectural result for {form} draw {draw}, shaped ECX={cx:#x}')
        counts[form,cx]+=1
    if not all(counts[f,v] for f in ['full','short'] for v in [0,1,0x10000,0x10001]):raise ValueError('missing counter class')
    return '640/640 match mathematical projection, PE32 CPU and pinned Unicorn; all eight form/shape cells reached'
if __name__=='__main__':print(check())
