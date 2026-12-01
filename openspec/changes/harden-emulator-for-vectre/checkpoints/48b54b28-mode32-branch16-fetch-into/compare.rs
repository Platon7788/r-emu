use remu64::{Engine,OwnedMemory,EngineMode,EmulatorError,Permission,Register};
use remu64::memory::MemoryTrait as _;
fn main(){
 let mut n=0;
 for source in std::env::args().skip(1){
  for row in std::fs::read_to_string(source).unwrap().lines(){
   let fields:Vec<_>=row.split_whitespace().map(|w|w.split_once('=').unwrap().1).collect();
   let [of,trap,code,site,record,ip,flags,delta,ax]=fields.as_slice() else {panic!("bad capture: {row}")};
   let num=|s:&str|u64::from_str_radix(s,16).unwrap();
   let site=num(site);let mut e:Engine<OwnedMemory>=Engine::new(EngineMode::Mode32);
   e.memory.map(site&!4095,4096,Permission::READ|Permission::EXEC).unwrap();
   e.memory.write_code(site,&[0xce]).unwrap();e.reg_write(Register::RFLAGS,num(flags));e.reg_write(Register::RAX,num(ax));e.reg_write(Register::RSP,0x900800);
   let r=e.emu_start(site,site+1,0,1);
   if *of=="0"{assert_eq!(*trap,"0");r.unwrap();assert_eq!(e.reg_read(Register::RIP),site+1);}
   else{assert_eq!(*trap,"1");assert_eq!((num(code),num(record),num(ip)),(0xc0000095,site,site+1));assert!(matches!(r,Err(EmulatorError::FaultsInUserMode(_))),"{r:?}");println!("native trap pc +1; public refusal pc offset {}",e.reg_read(Register::RIP) as i64-site as i64);}
   assert_eq!(e.reg_read(Register::RAX),num(ax));assert_eq!(e.reg_read(Register::RSP),0x900800+num(delta));assert_eq!(e.reg_read(Register::RFLAGS)&0xed7,num(flags)&0xed7);n+=1
  }
 }
 assert_eq!(n,4);println!("four public stop/complete observations checked");
}