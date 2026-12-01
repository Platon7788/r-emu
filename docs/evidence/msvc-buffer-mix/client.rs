use rdex::facts::{MemoryTrait, Permission};
use rdex::{Abi, ArgumentType, FunctionExecutor, PeProcess, ReturnKind, Win32Argument};
const DATA: u64 = 0x2600_0ff8;
fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert_eq!(args.len(), 3);
    let x86 = match args[0].as_str() {
        "32" => true,
        "64" => false,
        _ => panic!("width"),
    };
    let bytes = std::fs::read(&args[1]).unwrap();
    let image = PeProcess::from_bytes("arith_fixture.dll", &bytes).unwrap();
    let entry = image.base() + u64::from_str_radix(&args[2], 16).unwrap();
    let mut e = FunctionExecutor::new(&image).unwrap();
    e.enable_tracing(false);
    e.vm_context
        .engine
        .memory
        .map(DATA & !4095, 8192, Permission::READ | Permission::WRITE)
        .unwrap();
    for (k, key) in [0u32, 1, 31, 0x80000000, u32::MAX].into_iter().enumerate() {
        for (s, n) in [0u32, 1, 7, 16].into_iter().enumerate() {
            let (mut key, mut n) = (key, n);
            let data: Vec<u8> = (0..18u32)
                .flat_map(|i| (i.wrapping_mul(0x10203041) ^ key).to_le_bytes())
                .collect();
            e.vm_context.engine.memory.write(DATA, &data).unwrap();
            for pass in 0..2 {
                let values = [DATA as u32 + 4, n, key];
                let ret = if x86 {
                    let out = e
                        .execute_win32_function(
                            entry,
                            Abi::Cdecl32,
                            values.into_iter().map(Win32Argument::Integer).collect(),
                            ReturnKind::InRegister,
                        )
                        .unwrap();
                    assert_eq!(out.esp_after, out.entry_esp + 4);
                    out.eax
                } else {
                    e.execute_function(
                        entry,
                        values
                            .into_iter()
                            .map(|x| ArgumentType::Integer(x.into()))
                            .collect(),
                    )
                    .unwrap();
                    e.get_return_value() as u32
                };
                let mut bytes = [0u8; 72];
                e.vm_context.engine.memory.read(DATA, &mut bytes).unwrap();
                print!("{k},{s},{pass},{ret:08x}");
                for v in bytes.chunks_exact(4) {
                    print!(",{:08x}", u32::from_le_bytes(v.try_into().unwrap()));
                }
                println!();
                key = ret ^ 0x55555555;
                n = 16 - n;
            }
        }
    }
}
