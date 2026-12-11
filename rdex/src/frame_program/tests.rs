use super::*;

/// A 64 KiB stack image at 0x1_0000: `read` answers little-endian words
/// inside it and nothing outside.
struct Stack {
    base: u32,
    bytes: Vec<u8>,
}

impl Stack {
    fn new() -> Self {
        Self {
            base: 0x1_0000,
            bytes: vec![0; 0x1_0000],
        }
    }

    fn put(&mut self, address: u32, value: u32) {
        let at = (address - self.base) as usize;
        self.bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn read(&self, address: u32) -> Option<u32> {
        let at = address.checked_sub(self.base)? as usize;
        let word = self.bytes.get(at..at.checked_add(4)?)?;
        Some(u32::from_le_bytes(word.try_into().ok()?))
    }
}

fn vars(pairs: &[(&str, u32)]) -> BTreeMap<Box<str>, u32> {
    pairs.iter().map(|&(k, v)| (k.into(), v)).collect()
}

fn run(
    text: &str,
    variables: &mut BTreeMap<Box<str>, u32>,
    stack: &Stack,
) -> Result<(), FrameProgramError> {
    FrameProgram::parse(text)?.evaluate(variables, &mut |a| stack.read(a))
}

/// The FPO shape MSVC writes for a function without a frame pointer: the
/// return address sits at `.raSearch`, and the caller's ESP is just above.
#[test]
fn the_frameless_program_finds_the_return_address_and_the_callers_esp() {
    let mut stack = Stack::new();
    stack.put(0x1_2010, 0x0040_1234);
    let mut v = vars(&[(".raSearch", 0x1_2010), ("$esp", 0x1_2000)]);
    run(
        "$T0 .raSearch = $eip $T0 ^ = $esp $T0 4 + =",
        &mut v,
        &stack,
    )
    .unwrap();
    assert_eq!(v["$eip"], 0x0040_1234);
    assert_eq!(v["$esp"], 0x1_2014);
    assert_eq!(v["$T0"], 0x1_2010);
}

/// The EBP-frame shape, with a saved callee register restored through `^`.
#[test]
fn the_ebp_frame_program_restores_ebp_eip_esp_and_a_saved_register() {
    let mut stack = Stack::new();
    stack.put(0x1_3000, 0x1_3100); // saved EBP
    stack.put(0x1_3004, 0x0040_5678); // return address
    stack.put(0x1_2ff0, 0xdead_beef); // saved EBX, 16 below EBP
    let mut v = vars(&[("$ebp", 0x1_3000), ("$esp", 0x1_2fe0)]);
    run(
        "$T0 $ebp = $eip $T0 4 + ^ = $ebp $T0 ^ = $esp $T0 8 + = $ebx $T0 16 - ^ =",
        &mut v,
        &stack,
    )
    .unwrap();
    assert_eq!(v["$eip"], 0x0040_5678);
    assert_eq!(v["$ebp"], 0x1_3100);
    assert_eq!(v["$esp"], 0x1_3008);
    assert_eq!(v["$ebx"], 0xdead_beef);
}

#[test]
fn every_operator_computes_on_32_bits() {
    let stack = Stack::new();
    let mut v = BTreeMap::new();
    run(
        "$a 7 3 + = $b 3 7 - = $c 4294967295 2 * = $d 7 3 / = $e 7 3 % = $f 4103 16 @ =",
        &mut v,
        &stack,
    )
    .unwrap();
    assert_eq!(v["$a"], 10);
    assert_eq!(v["$b"], 3u32.wrapping_sub(7));
    assert_eq!(v["$c"], 4294967294);
    assert_eq!(v["$d"], 2);
    assert_eq!(v["$e"], 1);
    assert_eq!(v["$f"], 4096);
}

#[test]
fn every_refusal_is_named() {
    let stack = Stack::new();
    let cases: &[(&str, FrameProgramError)] = &[
        ("$a 1 0 / =", FrameProgramError::DivideByZero),
        ("$a 1 0 % =", FrameProgramError::DivideByZero),
        ("$a 8 3 @ =", FrameProgramError::BadAlignment { by: 3 }),
        ("$a 8 0 @ =", FrameProgramError::BadAlignment { by: 0 }),
        (
            "$a $nobody =",
            FrameProgramError::Undefined {
                name: "$nobody".into(),
            },
        ),
        ("1 2 =", FrameProgramError::AssignToValue),
        ("1 +", FrameProgramError::StackUnderflow { operator: "+" }),
        ("$a +", FrameProgramError::Undefined { name: "$a".into() }),
        (
            "0x10",
            FrameProgramError::BadToken {
                token: "0x10".into(),
            },
        ),
        ("^", FrameProgramError::StackUnderflow { operator: "^" }),
        ("=", FrameProgramError::StackUnderflow { operator: "=" }),
        ("$a 5 = 7", FrameProgramError::Unbalanced { left: 1 }),
        ("$a 16 ^ =", FrameProgramError::Unreadable { address: 16 }),
        (
            "$a 4294967296 =",
            FrameProgramError::NumberTooLarge {
                token: "4294967296".into(),
            },
        ),
        (
            "$a 1 & =",
            FrameProgramError::BadToken { token: "&".into() },
        ),
        ("$ 1 =", FrameProgramError::BadToken { token: "$".into() }),
        (
            "$a=",
            FrameProgramError::BadToken {
                token: "$a=".into(),
            },
        ),
        ("-1", FrameProgramError::BadToken { token: "-1".into() }),
    ];
    for (text, want) in cases {
        let mut v = BTreeMap::new();
        assert_eq!(run(text, &mut v, &stack).unwrap_err(), *want, "{text}");
        // Every refusal has a sentence that is not empty.
        assert!(!want.to_string().is_empty());
    }
}

#[test]
fn the_ceilings_are_refusals_not_allocations() {
    let stack = Stack::new();
    let long = "1 ".repeat(MAX_FRAME_PROGRAM_TOKENS + 1);
    assert_eq!(
        FrameProgram::parse(&long).unwrap_err(),
        FrameProgramError::TooLong {
            tokens: MAX_FRAME_PROGRAM_TOKENS + 1
        }
    );
    // Exactly at the token ceiling parses.
    assert!(FrameProgram::parse(&"1 ".repeat(MAX_FRAME_PROGRAM_TOKENS)).is_ok());

    let deep = "1 ".repeat(MAX_FRAME_PROGRAM_STACK + 1);
    let mut v = BTreeMap::new();
    assert_eq!(
        run(&deep, &mut v, &stack).unwrap_err(),
        FrameProgramError::StackTooDeep
    );

    let mut many = String::new();
    for i in 0..=MAX_FRAME_PROGRAM_VARIABLES {
        many.push_str(&format!("$v{i} 1 = "));
    }
    let mut v = BTreeMap::new();
    assert_eq!(
        run(&many, &mut v, &stack).unwrap_err(),
        FrameProgramError::TooManyVariables
    );
    // Reassigning a name already set does not count against the ceiling.
    let mut v = vars(&[("$esp", 1)]);
    let again = "$esp 2 = ".repeat(MAX_FRAME_PROGRAM_VARIABLES + 4);
    run(&again, &mut v, &stack).unwrap();
    assert_eq!(v["$esp"], 2);
}

/// A name pushed and then assigned keeps its old value as an operand until
/// `=` runs: `$esp $esp 4 + =` reads the old ESP.
#[test]
fn a_name_is_read_when_an_operator_needs_it() {
    let stack = Stack::new();
    let mut v = vars(&[("$esp", 100)]);
    run("$esp $esp 4 + = $T1 $esp =", &mut v, &stack).unwrap();
    assert_eq!(v["$esp"], 104);
    assert_eq!(v["$T1"], 104);
}

#[test]
fn an_empty_program_changes_nothing() {
    let stack = Stack::new();
    let mut v = vars(&[("$esp", 5)]);
    run("  \t\n", &mut v, &stack).unwrap();
    assert_eq!(v, vars(&[("$esp", 5)]));
}
