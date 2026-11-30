"""Compare only four fixed store cases, retaining differences at intermediate stops."""
import argparse,copy,hashlib,json,re
from pathlib import Path
P=4096
PC=0x1000
PAGES=(0,P,2*P,3*P,4*P,5*P)
STAGES=('before','refused','mapped','resumed')
KEYS={(b,c) for b in (32,64) for c in ('seam','hole')}
h=lambda a:hashlib.sha256(a).hexdigest()
def require(ok,msg):
    if not ok:raise ValueError(msg)
def read_client(path):
    rows={k:{'events':[],'states':{},'near_tail':{}} for k in KEYS}
    for line in path.read_text().splitlines():
        kind,bits,case,*fields=line.split()
        bits=int(bits);r=rows[bits,case]
        if kind in ('F','E'):
            address,width=fields;ev=[int(address,16),int(width)]
            if kind=='F':r['events'].append(ev)
            else:
                require('error' not in r,'duplicate guest refusal')
                r['error']=ev
        else:
            require(kind=='S','unexpected client row')
            stage,ip,flags,*vals=fields;n=8 if bits==32 else 16
            require(len(vals)==n+6 and stage not in r['states'] and stage in STAGES,'state roster')
            pages=[]
            for page,x in zip(PAGES,vals[n:],strict=True):
                if x=='-':pages.append(None);continue
                perm,encoded=x.split(':');bs=bytes.fromhex(encoded);require(len(bs)==P,'short page')
                pages.append({'perm':int(perm),'sha256':h(bs)})
                if page==0x2000:r['near_tail'][stage]=bs[-4:].hex()
            r['states'][stage]={'ip':int(ip,16),'flags':int(flags,16),'regs':[int(x,16) for x in vals[:n]],'pages':pages}
    for r in rows.values():require(set(r['states'])==set(STAGES) and 'error' in r,'incomplete client')
    return rows
def expected(bits,case,stage):
    dest=0x3011 if case=='hole' else 0x2ffe
    regs=[(0x10100 if bits==32 else 0x1122334400000100)+i for i in range(bits//4)]
    regs[1]=dest;regs[2]=0x12345678
    bs={0x1000:bytearray(bytes.fromhex('89 11')+bytes(P-2)),0x2000:bytearray([0xa5])*P,0x4000:bytearray([0x5a])*P}
    if stage in ('mapped','resumed'):bs[0x3000]=bytearray(P)
    if stage=='resumed':
        for i,v in enumerate(bytes.fromhex('78 56 34 12')):
            a=dest+i;bs[a&~(P-1)][a%P]=v
    return {'ip':0x1002 if stage=='resumed' else 0x1000,'flags':0x247,'regs':regs,
            'pages':[{'perm':5 if p==P else 3,'sha256':h(bs[p])} if p in bs else None for p in PAGES]}
def compare(remu,peer,native):
    identity=peer['identity']
    require(identity.get('core_sha256')=='010d85dce84b8f6ffaec3d5420f1b5f7768f859eb831be574c7da23e656ee8f1'
            and identity.get('binding')=='2.1.4', 'unqualified peer')
    peers={(r['bits'],r['case']):r for r in peer['observations']}
    require(len(peer['observations'])==4 and set(peers)==KEYS,'peer roster')
    out=[]
    for bits,case in sorted(KEYS):
        a,b=remu[bits,case],peers[bits,case]
        want=[0x3011,4] if case=='hole' else [0x3000,2]
        require(a['events']==[want] and a['error']==want,'Remu write refusal')
        require(b['error']['kind']=='write_unmapped' and set(b['states'])==set(STAGES),'peer completion')
        require(b['events']==([[0x3011,4]] if case=='hole' else [[0x3000,1],[0x3001,1]]),'unexpected peer fault ranges')
        eq={}
        for s in STAGES:
            x,y=a['states'][s],b['states'][s];e=expected(bits,case,s)
            remu_expected=copy.deepcopy(e)
            # Public scalar-decline contract: post-decode IP. This is not
            # the Windows exception IP or Unicorn's resumable EIP/RIP.
            if s in ('refused','mapped'):remu_expected['ip']=PC+2
            require(x==remu_expected,f'client vs independent byte/state model: {bits} {case} {s}')
            eq[s]=x==y
            # Do not ignore any other field or page in the observed divergence.
            if case=='seam' and s in ('refused','mapped'):
                e['pages'][2]['sha256']=h(b'\xa5'*(P-2)+bytes.fromhex('78 56'))
            require(y==e,f'unexpected peer state: {bits} {case} {s}')
        arch='x86' if bits==32 else 'x64'
        n=native[arch];expected_offset=4096 if case=='seam' else 4113
        require(n['instruction']=='89 11' and n['stdout'].count(f'REFUSED {case} offset={expected_offset} faults=1 changed=0 tail=a5a5a5a5')==1 and n['stdout'].count(f'RESUMED {case} bytes=78563412 all8192=ok')==1,'native witness incomplete')
        out.append(dict(bits=bits,case=case,exact_state_parity=eq,remu_fault=a['error'],peer_faults=b['events'],native_changed_prefix_bytes=0,
                        refused_ip={'remu':a['states']['refused']['ip'],'unicorn':b['states']['refused']['ip']},
                        remu_near_tail=a['near_tail']['refused'],peer_near_tail=b['near_tail']['refused']))
    return out
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('dir',type=Path);args=p.parse_args();d=args.dir
    a=read_client(d/'i686-pc-windows-msvc.out');b=read_client(d/'x86_64-pc-windows-msvc.out');require(a==b,'host-width divergence')
    peer=json.loads((d/'peer.json').read_bytes());native=json.loads((d/'native.json').read_bytes())
    obs=compare(a,peer,native); controls=[]
    for label in ['register','fault','near','far','native','roster','identity']:
        bad=copy.deepcopy(a);u=copy.deepcopy(peer);n=copy.deepcopy(native)
        if label=='register':bad[64,'hole']['states']['resumed']['regs'][0]^=1
        if label=='fault':bad[32,'seam']['error'][1]=4
        if label=='near':u['observations'][1]['states']['refused']['pages'][2]['sha256']='0'*64
        if label=='far':bad[32,'seam']['states']['resumed']['pages'][3]['sha256']='0'*64
        if label=='native':n['x64']['stdout']=[]
        if label=='roster':u['observations'].pop()
        if label=='identity':u['identity']['core_sha256']='0'*64
        try:compare(bad,u,n)
        except ValueError:controls.append(label)
        else:raise ValueError(f'negative control accepted: {label}')
    result=dict(kit=json.loads((d/'kit.json').read_bytes()),peer=peer['identity'],native=native,rows=obs,negative_controls=controls,timed=False)
    (d/'comparison.json').write_text(json.dumps(result,indent=2));print(json.dumps(obs));print('rejected:',controls)
