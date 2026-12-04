//! What Rust has for threads.

use std::sync::{Arc, Barrier, Condvar, Mutex, OnceLock, RwLock, mpsc};
use std::thread;
use std::time::Duration;

static ONCE: OnceLock<u32> = OnceLock::new();

fn main() {
    let (sender, receiver) = mpsc::channel();
    let barrier = Arc::new(Barrier::new(4));
    let shared = Arc::new(RwLock::new(0));
    for n in 0..4 {
        let (sender, barrier, shared) = (sender.clone(), barrier.clone(), shared.clone());
        thread::spawn(move || {
            barrier.wait();
            *shared.write().unwrap() += *ONCE.get_or_init(|| 5);
            thread::sleep(Duration::from_millis(n));
            sender.send(n).unwrap();
        });
    }
    drop(sender);
    println!("{}", receiver.iter().sum::<u64>());
    println!("{}", shared.read().unwrap());

    let pair = (Mutex::new(false), Condvar::new());
    let sum = thread::scope(|scope| {
        let waits = scope.spawn(|| {
            let ready = pair.0.lock().unwrap();
            drop(pair.1.wait_while(ready, |ready| !*ready).unwrap());
            6
        });
        *pair.0.lock().unwrap() = true;
        pair.1.notify_one();
        waits.join().unwrap()
    });
    println!("{sum}");
    let parked = thread::spawn(|| {
        thread::park();
        "parked"
    });
    parked.thread().unpark();
    println!("{}", parked.join().unwrap());
    let error = thread::Builder::new()
        .name("named".into())
        .spawn(|| std::panic::resume_unwind(Box::new(3)))
        .unwrap()
        .join();
    println!("{:?}", error.unwrap_err().downcast_ref::<i32>());
}
