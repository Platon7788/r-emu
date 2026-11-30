import argparse,hashlib,json,sys
from pathlib import Path
PC=4096;P=4096;PAGES=[0,PC,0x2000,0x3000,0x4000,0x5000]
PIN='010d85dce84b8f6ffaec3d5420f1b5f7768f859eb831be574c7da23e656ee8f1'
CASES=('hole','seam');STAGES=('before','refused','mapped','resumed')
h=lambda x:hashlib.sha256(x).hexdigest()
def compact(pages):
    return [None if v is None else {'perm':v[0],'sha256':h(v[1])} for v in pages]
def peer(repo):
    sys.path.insert(0,str(repo/'remu64/tests/peer_receipt'))
    from collect_unicorn_shapes import approved_backend
    identity,*_=approved_backend(PIN)
    import unicorn as u
    from unicorn import x86_const as x
    observations=[]
    for bits,mode in ((32,u.UC_MODE_32),(64,u.UC_MODE_64)):
        regs=(['EAX','ECX','EDX','EBX','ESP','EBP','ESI','EDI'] if bits==32 else ['RAX','RCX','RDX','RBX','RSP','RBP','RSI','RDI']+['R'+str(i) for i in range(8,16)])
        gr=[getattr(x,'UC_X86_REG_'+n) for n in regs]; ip=x.UC_X86_REG_EIP if bits==32 else x.UC_X86_REG_RIP
        for case,dest in [('hole',0x3011),('seam',0x2ffe)]:
            e=u.Uc(u.UC_ARCH_X86,mode)
            for addr,prot,bs in [(PC,5,bytes.fromhex('89 11')),(0x2000,3,b'\xa5'*P),(0x4000,3,b'\x5a'*P)]:
                e.mem_map(addr,P,prot);e.mem_write(addr,bs)
            for i,r in enumerate(gr):e.reg_write(r,(0x1122334400000100 if bits==64 else 0x10100)+i)
            e.reg_write(gr[2],0x12345678);e.reg_write(gr[1],dest);e.reg_write(ip,PC);e.reg_write(x.UC_X86_REG_EFLAGS,0x247)
            row=dict(bits=bits,case=case,events=[],states={})
            def state(tag):
                maps=list(e.mem_regions()); pages=[]
                for p in PAGES:
                    m=[z for z in maps if z[0]<=p<=z[1]]
                    if m: assert len(m)==1 and p+P-1<=m[0][1]
                    pages.append((m[0][2],bytes(e.mem_read(p,P))) if m else None)
                row['states'][tag]=dict(ip=e.reg_read(ip),flags=e.reg_read(x.UC_X86_REG_EFLAGS),regs=[e.reg_read(r) for r in gr],pages=compact(pages))
                row.setdefault('near_tail',{})[tag]=bytes(e.mem_read(0x2ffc,4)).hex()
            def fault(_e,t,a,n,_v,_user):
                assert t==u.UC_MEM_WRITE_UNMAPPED
                row['events'].append([a,n]);return False
            e.hook_add(u.UC_HOOK_MEM_WRITE_UNMAPPED,fault);state('before')
            try: e.emu_start(PC,PC+2,count=1)
            except u.UcError as ex:
                if ex.errno!=u.UC_ERR_WRITE_UNMAPPED:raise
                row['error']=dict(kind='write_unmapped',errno=ex.errno)
            else:raise ValueError('peer did not refuse the store')
            state('refused');e.mem_map(0x3000,P,3);state('mapped')
            e.emu_start(e.reg_read(ip),PC+2,count=1);state('resumed');observations.append(row)
    return dict(identity=identity,observations=observations)
if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('repo',type=Path);parser.add_argument('out',type=Path);args=parser.parse_args()
    result=peer(args.repo.resolve());args.out.write_text(json.dumps(result,indent=2))
    for v in result['observations']:print(v['bits'],v['case'],v['events'],v['near_tail'])
