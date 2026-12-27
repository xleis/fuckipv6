//! Modular 32-bit sequence-number comparisons (RFC 9293 §3.4).

pub fn lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

pub fn le(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) <= 0
}

pub fn gt(a: u32, b: u32) -> bool {
    lt(b, a)
}

pub fn ge(a: u32, b: u32) -> bool {
    le(b, a)
}

pub fn max(a: u32, b: u32) -> u32 {
    if gt(a, b) { a } else { b }
}

pub fn min(a: u32, b: u32) -> u32 {
    if lt(a, b) { a } else { b }
}

