// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SECTION VALIDATOR'S MACRO: [`Word`] and `abi_op!`, which states one validator as its field steps.

/// An unsigned ABI integer, widened to `u64` for a rule (no `as` cast at the rule site).
pub trait Word: Copy {
    /// The value as a `u64`.
    fn word(self) -> u64;
}

impl Word for u8 {
    fn word(self) -> u64 {
        u64::from(self)
    }
}

impl Word for u16 {
    fn word(self) -> u64 {
        u64::from(self)
    }
}

impl Word for u32 {
    fn word(self) -> u64 {
        u64::from(self)
    }
}

impl Word for u64 {
    fn word(self) -> u64 {
        self
    }
}

impl Word for usize {
    fn word(self) -> u64 {
        self as u64
    }
}

/// `abi_op! { <docs> pub fn check_<op>(<params>) as "<op>" for <out> { <steps> } }`: the validator
/// over its params (in their order), running the steps in order over `<out>` (one of the params).
///
/// Field steps (`<f>` is a field of `<out>`; a fault is named `"<op>.<f>"` unless `as "<name>"`
/// names it, which a nested path `<f>.<g>` must):
/// - `code(<f>, LO, HI);` [`Rule::UnknownCode`](super::check::Rule::UnknownCode) outside `LO..=HI`.
/// - `bits(<f>, MASK);` [`Rule::UnknownCode`](super::check::Rule::UnknownCode) for a bit outside `MASK`.
/// - `zero(<f>, <Rule>);` `<Rule>` when not `0`.
/// - `list(<ptr>, <len>, MAX);` [`Rule::NullWithCount`](super::check::Rule::NullWithCount) `"<op>.<ptr>"` for a count with a NULL
///   pointer, [`Rule::OverMax`](super::check::Rule::OverMax) `"<op>.<len>"` above `MAX`.
/// - `text(<f>);` an [`AbiStr`](super::call::AbiStr) never counted with a NULL pointer
///   ([`check::text`](super::check::text)); `named(<f>);` one that is also present
///   ([`check::named`](super::check::named)).
///
/// Explicit steps (plain Rust conditions, in place):
/// - `deny(<cond>, <Rule>, "<name>");` is `if <cond> { return Err(fault(Rule::<Rule>, "<name>")) }`.
/// - `when(<cond>) { <steps> }` is `if <cond> { <steps> }`.
/// - `then <fn>(<args>);` a cross-field rule in a plain function, called with `?`.
macro_rules! abi_op {
    (
        $(#[$m:meta])*
        $v:vis fn $check:ident ($($p:ident : $pt:ty),* $(,)?)
            as $op:literal for $o:ident { $($steps:tt)* }
    ) => {
        $(#[$m])*
        $v fn $check($($p: $pt),*) -> ::core::result::Result<(), $crate::abi::mechanism::check::Fault> {
            $crate::abi::mechanism::decl::abi_op!(@check $o, $op; $($steps)*);
            ::core::result::Result::Ok(())
        }
    };

    // ── the validator's steps, in order ──
    (@check $o:ident, $op:literal;) => {};
    // The explicit steps first: a `deny` or `list` must never read as a field step.
    (@check $o:ident, $op:literal; deny($cond:expr, $rule:ident, $n:expr); $($rest:tt)*) => {
        if $cond {
            return ::core::result::Result::Err($crate::abi::mechanism::check::fault(
                $crate::abi::mechanism::check::Rule::$rule,
                $n,
            ));
        }
        $crate::abi::mechanism::decl::abi_op!(@check $o, $op; $($rest)*);
    };
    (@check $o:ident, $op:literal; when($cond:expr) { $($inner:tt)* } $($rest:tt)*) => {
        if $cond {
            $crate::abi::mechanism::decl::abi_op!(@check $o, $op; $($inner)*);
        }
        $crate::abi::mechanism::decl::abi_op!(@check $o, $op; $($rest)*);
    };
    (@check $o:ident, $op:literal; then $hand:ident ($($a:expr),* $(,)?); $($rest:tt)*) => {
        $hand($($a),*)?;
        $crate::abi::mechanism::decl::abi_op!(@check $o, $op; $($rest)*);
    };
    (@check $o:ident, $op:literal; list($ptr:ident, $len:ident, $max:expr); $($rest:tt)*) => {
        $crate::abi::mechanism::check::listed($o.$ptr, $o.$len, concat!($op, ".", stringify!($ptr)))?;
        if $crate::abi::mechanism::decl::Word::word($o.$len) > $crate::abi::mechanism::decl::Word::word($max) {
            return ::core::result::Result::Err($crate::abi::mechanism::check::fault(
                $crate::abi::mechanism::check::Rule::OverMax,
                concat!($op, ".", stringify!($len)),
            ));
        }
        $crate::abi::mechanism::decl::abi_op!(@check $o, $op; $($rest)*);
    };
    // `zero`'s rule is an identifier, which an `expr` argument would hide.
    (@check $o:ident, $op:literal; zero($f:ident, $rule:ident); $($rest:tt)*) => {
        $crate::abi::mechanism::decl::abi_op!(@check $o, $op; zero($f, $rule) as concat!($op, ".", stringify!($f)); $($rest)*);
    };
    // A field step with no name: its name is "<op>.<f>".
    (@check $o:ident, $op:literal; $step:ident($f:ident $(, $arg:expr)*); $($rest:tt)*) => {
        $crate::abi::mechanism::decl::abi_op!(@check $o, $op; $step($f $(, $arg)*) as concat!($op, ".", stringify!($f)); $($rest)*);
    };
    (@check $o:ident, $op:literal; code($($f:ident).+, $lo:expr, $hi:expr) as $n:expr; $($rest:tt)*) => {
        $crate::abi::mechanism::check::code(
            $crate::abi::mechanism::decl::Word::word($o.$($f).+),
            $crate::abi::mechanism::decl::Word::word($lo),
            $crate::abi::mechanism::decl::Word::word($hi),
            $n,
        )?;
        $crate::abi::mechanism::decl::abi_op!(@check $o, $op; $($rest)*);
    };
    (@check $o:ident, $op:literal; bits($($f:ident).+, $mask:expr) as $n:expr; $($rest:tt)*) => {
        $crate::abi::mechanism::check::bits(
            $crate::abi::mechanism::decl::Word::word($o.$($f).+),
            $crate::abi::mechanism::decl::Word::word($mask),
            $n,
        )?;
        $crate::abi::mechanism::decl::abi_op!(@check $o, $op; $($rest)*);
    };
    (@check $o:ident, $op:literal; zero($($f:ident).+, $rule:ident) as $n:expr; $($rest:tt)*) => {
        if $crate::abi::mechanism::decl::Word::word($o.$($f).+) != 0 {
            return ::core::result::Result::Err($crate::abi::mechanism::check::fault(
                $crate::abi::mechanism::check::Rule::$rule,
                $n,
            ));
        }
        $crate::abi::mechanism::decl::abi_op!(@check $o, $op; $($rest)*);
    };
    (@check $o:ident, $op:literal; text($($f:ident).+) as $n:expr; $($rest:tt)*) => {
        $crate::abi::mechanism::check::text($o.$($f).+, $n)?;
        $crate::abi::mechanism::decl::abi_op!(@check $o, $op; $($rest)*);
    };
    (@check $o:ident, $op:literal; named($($f:ident).+) as $n:expr; $($rest:tt)*) => {
        $crate::abi::mechanism::check::named($o.$($f).+, $n)?;
        $crate::abi::mechanism::decl::abi_op!(@check $o, $op; $($rest)*);
    };
}
pub(crate) use abi_op;
