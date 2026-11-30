#[allow(dead_code)]
#[path = "../benches/common/mod.rs"]
mod stock;
use remu64::Register;
fn main() {
    println!("engine_bytes={}",std::mem::size_of::<remu64::Engine<remu64::OwnedMemory>>());
    const N: usize = 3_000_000;
    for (name,code) in [("hot",stock::hot_loop_code()),("straight",stock::straight_line_code(stock::STRAIGHT_LINE_BODY))] {
        let mut e=stock::engine_with(&code);
        let (a,b,offset) = if name=="hot" {(N/3,N/3,0)} else {
            let cycle=stock::STRAIGHT_LINE_BODY+1;
            (N/cycle*(cycle-1)+N%cycle,0,3*(N%cycle))
        };
        for pass in [1,2] {
            let ip=stock::run_engine(&mut e,N);
            let (rax,rbx)=(e.reg_read(Register::RAX),e.reg_read(Register::RBX));
            let spent=e.budget_spent().unwrap().instructions;
            assert_eq!((ip,rax,rbx,spent),(stock::CODE_BASE+offset as u64,(a*pass) as u64,(b*pass) as u64,(N*pass) as u64));
            println!("{name} pass={pass} rip={ip} rax={rax} rbx={rbx} retired={spent}");
        }
    }
}
