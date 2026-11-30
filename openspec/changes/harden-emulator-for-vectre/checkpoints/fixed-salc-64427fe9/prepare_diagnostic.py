from pathlib import Path
import subprocess,sys
base=Path(sys.argv[1]).resolve()
if subprocess.check_output(["git","rev-parse","HEAD"],cwd=base,text=True).strip() != '64427fe9138d1294e99541cd545dadef16ef52c4':
    raise SystemExit("use a disposable worktree at 64427fe9")
if subprocess.check_output(["git","status","--porcelain","--untracked-files=no"],cwd=base,text=True).strip():
    raise SystemExit("refusing modified worktree")
w=base/"remu64/tests/differential"
target=w/'main.rs'
src=target.read_text(); a=src.index('    fn run_mode32_case(');b=src.index('    fn run_case(',a);part=src[a:b]
def once(s,old,new):
    assert s.count(old)==1
    return s.replace(old,new)
part=once(part,'        for iter in 0..self.iters {','        let mut fixed = None;\n        for iter in 0..self.iters {')
part=once(part,'            let (native, native_stack) = self','''            if case.name == "fixed-salc-control" {
                assert_eq!(case.insn.as_slice(), &[0xd6]);
                let (f, bytes) = fixed.get_or_insert_with(|| (input, stack.clone()));
                input = *f;
                stack.copy_from_slice(bytes);
                assert!(input == *f && stack == *bytes);
                assert!(self.failures.is_empty() && self.comparisons == iter);
                if iter == 0 {
                    eprintln!("FIXED eax={:#x} flags={:#x} scratch={} base={:#x}", input.gpr[0],input.rflags,stack.len(),data_base);
                }
            }
            let (native, native_stack) = self''')
target.write_bytes((src[:a]+part+src[b:]).encode())
with (w/'decode.rs').open('a',newline='\n') as f:f.write("""
#[test]
fn fixed_salc_control() {
    assert!(host_supports_mode32());
    let mut h = Harness::new();
    h.iters = 16384;
    h.run_all(vec![Case::mode32("fixed-salc-control", vec![0xd6]).defined(ALL)]);
    assert_eq!(h.comparisons, h.iters);
    h.finish();
}
""")

with (w/"decode.rs").open("a",newline="\n") as f: f.write(Path(__file__).with_name("observe.txt").read_text())
