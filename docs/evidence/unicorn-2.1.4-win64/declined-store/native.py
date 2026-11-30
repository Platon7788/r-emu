import os,sys,json,re,pathlib,subprocess,hashlib
d=pathlib.Path(__file__).resolve().parent
vswhere=pathlib.Path(os.environ['ProgramFiles(x86)'])/'Microsoft Visual Studio/Installer/vswhere.exe'
vs=pathlib.Path(subprocess.check_output([str(vswhere),'-latest','-products','*','-requires','Microsoft.VisualStudio.Component.VC.Tools.x86.x64','-property','installationPath'],text=True).strip())
dev=vs/'VC/Auxiliary/Build/vcvarsall.bat'
results={}
for arch in ('x64','x86'):
    p=d/('native-'+arch);p.mkdir(exist_ok=True)
    cmd=f'call "{dev}" '+('amd64' if arch=='x64' else 'amd64_x86')+' >nul && cl /nologo /O2 /GL- /W4 /WX /c ../fixed_store.c && dumpbin /disasm fixed_store.obj > fixed_store.asm && cl /nologo /O2 /W4 /WX ../native.c fixed_store.obj /Fe:witness.exe'
    (p/'build.cmd').write_text('@echo off\n'+cmd+'\n',encoding='ascii');q=subprocess.run(['cmd.exe','/d','/c','build.cmd'],cwd=p,capture_output=True);(p/'build.out').write_bytes(q.stdout);(p/'build.err').write_bytes(q.stderr);(p/'build.exit').write_text(str(q.returncode))
    if q.returncode:print(q.stdout[-1000:],q.stderr[-1000:]);q.check_returncode()
    asm=(p/'fixed_store.asm').read_text();assert re.search(r'89 11\s+mov\s+dword ptr \[(?:r|e)cx\],edx',asm,re.I),asm
    q=subprocess.run([str(p/'witness.exe')],cwd=p,capture_output=True,timeout=15);(p/'run.out').write_bytes(q.stdout);(p/'run.err').write_bytes(q.stderr);(p/'run.exit').write_text(str(q.returncode));q.check_returncode(); print(arch,q.stdout.decode(),flush=True)
    results[arch]={'sha256':hashlib.sha256((p/'witness.exe').read_bytes()).hexdigest(),'stdout':q.stdout.decode().splitlines(),'instruction':'89 11'}
(d/'native.json').write_text(json.dumps(results,indent=2))
