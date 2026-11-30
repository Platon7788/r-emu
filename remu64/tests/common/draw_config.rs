//! Pure draw configuration shared by the differential and fixed hardware tests.
/// Mix a case name into the base seed so each instruction gets an independent
/// stream and adding a case cannot shift another case's inputs.
pub fn seed_for(base: u64, name: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in name.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    base ^ h
}

/// Read a `0x`-or-decimal override, and *fail loudly* on a malformed one.
/// Silently falling back to the default would let `REMU64_DIFF_SEED=0xdeadbeef`
/// re-run the default seed while appearing to explore new inputs — a fuzz run
/// that lies about its coverage is worse than no fuzz run.
pub fn env_num(key: &str, default: u64) -> u64 {
    let Ok(raw) = std::env::var(key) else {
        return default;
    };
    let text = raw.trim();
    let parsed = match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => text.parse::<u64>(),
    };
    parsed.unwrap_or_else(|e| panic!("{key}={raw:?} is not a valid number: {e}"))
}
