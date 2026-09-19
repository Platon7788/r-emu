//! A Rust crate whose symbol table is the demangle oracle's Rust-v0 leg.
//!
//! Built at test time by `demangle_host_oracle.rs` as an object file
//! (`--crate-type lib --emit obj -C symbol-mangling-version=v0`), whose COFF
//! symbol table carries **every** function including the generic
//! instantiations and closures a PDB's public symbols leave out (measured:
//! a `bin` build of this file put 33 `_R` names in its PDB's publics, none
//! of them ours). The shapes below give the v0 grammar something to say: generics
//! with several instantiations, closures, trait impls for foreign and local
//! types, a `dyn Trait` vtable, nested modules, an inherent impl on a
//! generic, a const generic.
//!
//! The oracle's ground truth for this file is
//! `demangle_host_oracle::EXPECTED_V0_NAMES`: the demangled spelling of items
//! we know are here because we wrote them. Add an item, add its name there.
//!
//! `#![allow(...)]` rather than tidy, because what matters is the symbols it
//! emits, and `-C opt-level=0` plus `#[inline(never)]` keeps every one.

#![allow(dead_code, clippy::all)]

use std::fmt::Display;

pub mod outer {
    pub mod inner {
        pub struct Deep<T>(pub T);

        impl<T: Clone> Deep<T> {
            #[inline(never)]
            pub fn duplicate(&self) -> (T, T) {
                (self.0.clone(), self.0.clone())
            }
        }

        pub trait Describe {
            fn describe(&self) -> String;
        }

        impl Describe for u32 {
            #[inline(never)]
            fn describe(&self) -> String {
                format!("u32 {self}")
            }
        }

        impl<T: std::fmt::Debug> Describe for Deep<T> {
            #[inline(never)]
            fn describe(&self) -> String {
                format!("deep {:?}", self.0)
            }
        }
    }
}

pub struct Matrix<const N: usize> {
    cells: [[f64; N]; N],
}

impl<const N: usize> Matrix<N> {
    #[inline(never)]
    pub fn trace(&self) -> f64 {
        (0..N).map(|i| self.cells[i][i]).sum()
    }
}

#[inline(never)]
pub fn show_all<T: Display>(items: &[T]) -> String {
    items
        .iter()
        .map(|item| item.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

#[inline(never)]
pub fn apply_twice<F: Fn(i64) -> i64>(f: F, x: i64) -> i64 {
    f(f(x))
}

pub enum Shape {
    Circle { radius: f32 },
    Square(f32),
    Empty,
}

impl Shape {
    #[inline(never)]
    pub fn area(&self) -> f32 {
        match self {
            Shape::Circle { radius } => 3.14159 * radius * radius,
            Shape::Square(side) => side * side,
            Shape::Empty => 0.0,
        }
    }
}

#[inline(never)]
pub fn boxed_describer(flag: bool) -> Box<dyn outer::inner::Describe> {
    if flag {
        Box::new(7u32)
    } else {
        Box::new(outer::inner::Deep("x"))
    }
}

/// Uses everything above, so every instantiation exists.
#[inline(never)]
pub fn entry() -> String {
    let deep = outer::inner::Deep(41u8);
    let (a, b) = deep.duplicate();
    let matrix = Matrix::<3> {
        cells: [[1.0, 0.0, 0.0], [0.0, 2.0, 0.0], [0.0, 0.0, 3.0]],
    };
    let offset = a as i64 + b as i64;
    let doubled = apply_twice(|v| v * 2 + offset, 5);
    let shown = show_all(&[1u16, 2, 3]) + &show_all(&["a", "b"]);
    let shapes = [Shape::Circle { radius: 1.0 }, Shape::Square(2.0), Shape::Empty];
    let total: f32 = shapes.iter().map(Shape::area).sum();
    let described = boxed_describer(doubled > 0).describe();
    format!("{} {} {} {} {}", matrix.trace(), doubled, shown, total, described)
}
