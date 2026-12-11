//! The x86 frame-data program evaluator: the postfix language a PDB's
//! `FrameData` stream uses to say how one frame of 32-bit code finds its
//! caller (task x86-call-stack, tier 1).
//!
//! # The language
//!
//! A program is whitespace-separated tokens in reverse Polish notation, the
//! form dbghelp's x86 walker evaluates, for example
//!
//! ```text
//! $T0 .raSearch = $eip $T0 ^ = $esp $T0 4 + =
//! ```
//!
//! - **Identifiers** start with `$` (registers such as `$eip`, `$esp`,
//!   `$ebp`, `$ebx`, `$esi`, `$edi`, and temporaries `$T0`..) or `.`
//!   (the walker's own values: `.raSearch`, `.raSearchStart`, `.cbLocals`,
//!   `.cbParams`, `.cbSavedRegs`).
//! - **Numbers** are unsigned decimal.
//! - **Binary operators** `+ - * / %` work on 32-bit values, wrapping like
//!   the 32-bit machine they describe; `@` aligns down: `a b @` is
//!   `a & !(b - 1)`, `b` a power of two.
//! - **`^`** is unary: it reads the 32-bit little-endian value at the address
//!   on top of the stack.
//! - **`=`** assigns: `name value =` stores `value` into `name`.
//!
//! # What is refused, and why every refusal names itself
//!
//! The text comes from a file this crate did not write, so nothing in it is
//! trusted: a program longer than [`MAX_FRAME_PROGRAM_TOKENS`], a stack deeper
//! than [`MAX_FRAME_PROGRAM_STACK`], more than [`MAX_FRAME_PROGRAM_VARIABLES`]
//! names, a read of a name nobody set, division by zero, an alignment that is
//! not a power of two, an unreadable address, an operator short of operands
//! or a program that leaves values on the stack: each is a
//! [`FrameProgramError`] variant, never a guessed value. A wrong frame is
//! worse than a stop. The evaluator has no host access: memory is read only
//! through the caller's closure.
//!
//! [`MAX_FRAME_PROGRAM_TOKENS`]: crate::limits::MAX_FRAME_PROGRAM_TOKENS
//! [`MAX_FRAME_PROGRAM_STACK`]: crate::limits::MAX_FRAME_PROGRAM_STACK
//! [`MAX_FRAME_PROGRAM_VARIABLES`]: crate::limits::MAX_FRAME_PROGRAM_VARIABLES

use std::collections::BTreeMap;
use std::fmt;

use crate::limits::{
    MAX_FRAME_PROGRAM_STACK, MAX_FRAME_PROGRAM_TOKENS, MAX_FRAME_PROGRAM_VARIABLES,
};

/// One token of a parsed program.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Name(Box<str>),
    Number(u32),
    Binary(BinaryOp),
    Deref,
    Assign,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BinaryOp {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    Align,
}

/// A value on the evaluation stack: a name not yet read, or a number.
///
/// A name stays a name until an operator needs its value, because `=` needs
/// the name itself as its target.
#[derive(Debug, Clone)]
enum Slot {
    Name(Box<str>),
    Value(u32),
}

/// Why a program was refused. Every variant is a reason not to trust the
/// frame; none is recovered from by guessing.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FrameProgramError {
    /// More tokens than `MAX_FRAME_PROGRAM_TOKENS`.
    TooLong { tokens: usize },
    /// A token that is no identifier, number or operator.
    BadToken { token: String },
    /// A number that does not fit 32 bits.
    NumberTooLarge { token: String },
    /// An operator found fewer operands than it takes.
    StackUnderflow { operator: &'static str },
    /// The stack grew past `MAX_FRAME_PROGRAM_STACK`.
    StackTooDeep,
    /// The target of `=` is a number, not a name.
    AssignToValue,
    /// A name was read before anything set it.
    Undefined { name: String },
    /// More distinct names than `MAX_FRAME_PROGRAM_VARIABLES`.
    TooManyVariables,
    /// `/` or `%` by zero.
    DivideByZero,
    /// `@` by a value that is not a power of two.
    BadAlignment { by: u32 },
    /// `^` at an address the memory closure could not read.
    Unreadable { address: u32 },
    /// Values were left on the stack when the program ended.
    Unbalanced { left: usize },
}

impl fmt::Display for FrameProgramError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong { tokens } => write!(
                f,
                "frame program has {tokens} tokens, above MAX_FRAME_PROGRAM_TOKENS ({MAX_FRAME_PROGRAM_TOKENS})"
            ),
            Self::BadToken { token } => write!(
                f,
                "frame program token {token:?} is not an identifier, number or operator"
            ),
            Self::NumberTooLarge { token } => {
                write!(f, "frame program number {token} does not fit 32 bits")
            }
            Self::StackUnderflow { operator } => write!(
                f,
                "frame program operator {operator} found too few operands"
            ),
            Self::StackTooDeep => write!(
                f,
                "frame program stack grew past MAX_FRAME_PROGRAM_STACK ({MAX_FRAME_PROGRAM_STACK})"
            ),
            Self::AssignToValue => write!(f, "frame program assigns to a number, not a name"),
            Self::Undefined { name } => {
                write!(f, "frame program reads {name} before anything set it")
            }
            Self::TooManyVariables => write!(
                f,
                "frame program names more than MAX_FRAME_PROGRAM_VARIABLES ({MAX_FRAME_PROGRAM_VARIABLES}) values"
            ),
            Self::DivideByZero => write!(f, "frame program divides by zero"),
            Self::BadAlignment { by } => {
                write!(f, "frame program aligns by {by}, not a power of two")
            }
            Self::Unreadable { address } => {
                write!(f, "frame program reads unreadable memory at {address:#x}")
            }
            Self::Unbalanced { left } => {
                write!(f, "frame program leaves {left} values on the stack")
            }
        }
    }
}

impl std::error::Error for FrameProgramError {}

/// A parsed frame-data program, ready to evaluate against one frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FrameProgram {
    tokens: Vec<Token>,
}

impl FrameProgram {
    /// Parse `text`, refusing it by name rather than guessing at a token.
    pub(crate) fn parse(text: &str) -> Result<Self, FrameProgramError> {
        let mut tokens = Vec::new();
        for raw in text.split_ascii_whitespace() {
            if tokens.len() == MAX_FRAME_PROGRAM_TOKENS {
                return Err(FrameProgramError::TooLong {
                    tokens: text.split_ascii_whitespace().count(),
                });
            }
            tokens.push(parse_token(raw)?);
        }
        Ok(Self { tokens })
    }

    /// Run the program over `variables`, which holds the frame's inputs
    /// (registers and the walker's `.` values) and receives every
    /// assignment. Memory is read only through `read`.
    ///
    /// On an error `variables` may hold the assignments made before it;
    /// the caller discards them with the frame.
    pub(crate) fn evaluate(
        &self,
        variables: &mut BTreeMap<Box<str>, u32>,
        read: &mut dyn FnMut(u32) -> Option<u32>,
    ) -> Result<(), FrameProgramError> {
        let mut stack: Vec<Slot> = Vec::new();
        for token in &self.tokens {
            match token {
                Token::Name(name) => push(&mut stack, Slot::Name(name.clone()))?,
                Token::Number(value) => push(&mut stack, Slot::Value(*value))?,
                Token::Binary(op) => {
                    let right = pop_value(&mut stack, variables, op.symbol())?;
                    let left = pop_value(&mut stack, variables, op.symbol())?;
                    stack.push(Slot::Value(op.apply(left, right)?));
                }
                Token::Deref => {
                    let address = pop_value(&mut stack, variables, "^")?;
                    let value = read(address).ok_or(FrameProgramError::Unreadable { address })?;
                    stack.push(Slot::Value(value));
                }
                Token::Assign => {
                    let value = pop_value(&mut stack, variables, "=")?;
                    let target = stack
                        .pop()
                        .ok_or(FrameProgramError::StackUnderflow { operator: "=" })?;
                    let Slot::Name(name) = target else {
                        return Err(FrameProgramError::AssignToValue);
                    };
                    if !variables.contains_key(&name)
                        && variables.len() >= MAX_FRAME_PROGRAM_VARIABLES
                    {
                        return Err(FrameProgramError::TooManyVariables);
                    }
                    variables.insert(name, value);
                }
            }
        }
        if stack.is_empty() {
            Ok(())
        } else {
            Err(FrameProgramError::Unbalanced { left: stack.len() })
        }
    }
}

impl BinaryOp {
    fn symbol(self) -> &'static str {
        match self {
            Self::Add => "+",
            Self::Sub => "-",
            Self::Mul => "*",
            Self::Div => "/",
            Self::Rem => "%",
            Self::Align => "@",
        }
    }

    fn apply(self, left: u32, right: u32) -> Result<u32, FrameProgramError> {
        Ok(match self {
            Self::Add => left.wrapping_add(right),
            Self::Sub => left.wrapping_sub(right),
            Self::Mul => left.wrapping_mul(right),
            Self::Div => left
                .checked_div(right)
                .ok_or(FrameProgramError::DivideByZero)?,
            Self::Rem => left
                .checked_rem(right)
                .ok_or(FrameProgramError::DivideByZero)?,
            Self::Align => {
                if !right.is_power_of_two() {
                    return Err(FrameProgramError::BadAlignment { by: right });
                }
                left & !(right - 1)
            }
        })
    }
}

fn parse_token(raw: &str) -> Result<Token, FrameProgramError> {
    let token = match raw {
        "+" => Token::Binary(BinaryOp::Add),
        "-" => Token::Binary(BinaryOp::Sub),
        "*" => Token::Binary(BinaryOp::Mul),
        "/" => Token::Binary(BinaryOp::Div),
        "%" => Token::Binary(BinaryOp::Rem),
        "@" => Token::Binary(BinaryOp::Align),
        "^" => Token::Deref,
        "=" => Token::Assign,
        _ if raw.bytes().all(|b| b.is_ascii_digit()) => {
            Token::Number(raw.parse().map_err(|_| FrameProgramError::NumberTooLarge {
                token: raw.to_string(),
            })?)
        }
        _ if (raw.starts_with('$') || raw.starts_with('.'))
            && raw.len() > 1
            && raw[1..]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_') =>
        {
            Token::Name(raw.into())
        }
        _ => {
            return Err(FrameProgramError::BadToken {
                token: raw.chars().take(64).collect(),
            });
        }
    };
    Ok(token)
}

fn push(stack: &mut Vec<Slot>, slot: Slot) -> Result<(), FrameProgramError> {
    if stack.len() == MAX_FRAME_PROGRAM_STACK {
        return Err(FrameProgramError::StackTooDeep);
    }
    stack.push(slot);
    Ok(())
}

fn pop_value(
    stack: &mut Vec<Slot>,
    variables: &BTreeMap<Box<str>, u32>,
    operator: &'static str,
) -> Result<u32, FrameProgramError> {
    match stack.pop() {
        None => Err(FrameProgramError::StackUnderflow { operator }),
        Some(Slot::Value(value)) => Ok(value),
        Some(Slot::Name(name)) => {
            variables
                .get(&name)
                .copied()
                .ok_or_else(|| FrameProgramError::Undefined {
                    name: name.into_string(),
                })
        }
    }
}

#[cfg(test)]
mod tests;
