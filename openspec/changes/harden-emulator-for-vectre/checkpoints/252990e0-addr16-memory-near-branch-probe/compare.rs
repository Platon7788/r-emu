use remu64::{AccessKind,EmulatorError,EngineMode,Engine,OwnedMemory,Permission,Register};
use remu64::memory::MemoryTrait as _;
fn main(){
 let mut n=0;
 for f in std::env::args().skip(1){
  for row in std::fs::read_to_string(f).unwrap().lines(){
   let a:Vec<u64>=row.split_whitespace().map(|s|s.parse().unwrap()).collect(); assert_eq!(a.len(),10);
   let (op,flag,ip,target,path)=(a[0],a[1],a[2],a[3],a[4]);
   let code=[0x66,0x0f,if op==0{0x81}else{0x83},4,0];
   let mut e:Engine<OwnedMemory>=Engine::new(EngineMode::Mode32);
   e.memory.map(ip & !4095,8192,Permission::READ|Permission::EXEC).unwrap();
   e.memory.write_code(ip,&code).unwrap();
   e.reg_write(Register::RFLAGS,2 | if flag!=0 {if op==0{0x800}else{1}}else{0});
   e.emu_start(ip,ip+5,0,1).unwrap();
   let landed=e.reg_read(Register::RIP);
   if path==0 {assert_eq!(landed,ip+5);}
   else {assert_eq!(path,1);assert_eq!((landed,landed,landed,8),(a[6],a[7],a[8],a[5]));
    assert_eq!(landed,target);
    let res=e.emu_start(landed,ip+5,0,1);
    assert!(matches!(res,Err(EmulatorError::UnmappedMemory{address,kind:AccessKind::Fetch,..}) if address==landed),"{res:?}");
   }
   n+=1;
  }
 }
 assert_eq!(n,8);println!("8/8 native rows matched (taken fetch address and kind; untaken fallthrough)");
}