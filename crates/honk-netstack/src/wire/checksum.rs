//! RFC 1071 Internet checksum with a 64-bit accumulator.
//!
//! 2^16 ≡ 1 (mod 0xFFFF), so summing big-endian 64-bit words with end-around carry and
//! folding once at the end equals the 16-bit one's-complement sum. Whole 32-byte blocks are
//! summed as native-endian words into four 128-bit lanes instead, with no byte swap or carry
//! chain in the loop: a one's-complement sum commutes with byte swapping (RFC 1071 §2(B)), so
//! the lanes are folded and swapped once.

use std::net::IpAddr;

const BLOCK: usize = 32;

/// Folded one's-complement sum of `blocks` read as native-endian words. The four lanes are
/// separate locals: an array or iterator here defeats the size-optimized shipping build.
fn sum_blocks(blocks: &[[u8; BLOCK]]) -> u16 {
    let (mut l0, mut l1, mut l2, mut l3) = (0u128, 0u128, 0u128, 0u128);
    for block in blocks {
        let (w, _) = block.as_chunks::<8>();
        l0 += u128::from(u64::from_ne_bytes(w[0]));
        l1 += u128::from(u64::from_ne_bytes(w[1]));
        l2 += u128::from(u64::from_ne_bytes(w[2]));
        l3 += u128::from(u64::from_ne_bytes(w[3]));
    }
    let sum = l0 + l1 + l2 + l3;
    let (low, carry) = (sum as u64).overflowing_add((sum >> 64) as u64);
    fold16(low + u64::from(carry))
}

pub(super) fn fold16(mut a: u64) -> u16 {
    while a >> 16 != 0 {
        a = (a & 0xFFFF) + (a >> 16);
    }
    a as u16
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Checksum {
    acc: u64,
    /// High byte of a 16-bit word whose low byte arrives in the next `add`.
    odd: Option<u8>,
}

impl Checksum {
    pub fn new() -> Self {
        Self::default()
    }

    pub(super) fn accumulate(&mut self, v: u64) {
        let (s, carry) = self.acc.overflowing_add(v);
        self.acc = s + u64::from(carry);
    }

    /// Sums `data` starting at an even stream offset.
    fn add_even(&mut self, data: &[u8]) {
        let (blocks, rest) = data.as_chunks::<BLOCK>();
        if !blocks.is_empty() {
            let native = sum_blocks(blocks);
            self.accumulate(u64::from(u16::from_be_bytes(native.to_ne_bytes())));
        }
        let (chunks, rem) = rest.as_chunks::<8>();
        for &c in chunks {
            self.accumulate(u64::from_be_bytes(c));
        }
        self.tail(rem);
    }

    fn tail(&mut self, rem: &[u8]) {
        let (pairs, rem) = rem.as_chunks::<2>();
        for &p in pairs {
            self.accumulate(u64::from(u16::from_be_bytes(p)));
        }
        self.odd = rem.first().copied();
    }

    fn complete_odd(&mut self, lo: u8) {
        if let Some(hi) = self.odd.take() {
            self.accumulate(u64::from(u16::from_be_bytes([hi, lo])));
        }
    }

    pub fn add(&mut self, mut data: &[u8]) {
        if self.odd.is_some() {
            let Some((&lo, rest)) = data.split_first() else {
                return;
            };
            self.complete_odd(lo);
            data = rest;
        }
        self.add_even(data);
    }

    /// Must only be called at an even stream offset (no pending odd byte); for pseudo headers.
    pub fn add_u16(&mut self, v: u16) {
        debug_assert!(self.odd.is_none());
        self.accumulate(u64::from(v));
    }

    /// Must only be called at an even stream offset (no pending odd byte); for pseudo headers.
    pub fn add_u32(&mut self, v: u32) {
        debug_assert!(self.odd.is_none());
        self.accumulate(u64::from(v));
    }

    /// Copies `src` into `dst` and sums it while it is still in cache, with the same odd-byte
    /// carry as [`add`](Self::add).
    pub fn copy_add(&mut self, dst: &mut [u8], src: &[u8]) {
        dst.copy_from_slice(src);
        self.add(src);
    }

    /// Folded and complemented; a packet that carries its own checksum finishes as 0.
    pub fn finish(self) -> u16 {
        !self.fold()
    }

    /// Folded, not complemented: the seed a `CHECKSUM_PARTIAL` packet carries in its checksum
    /// field (the consumer sums the rest into it and complements).
    pub fn fold(self) -> u16 {
        let mut c = self;
        if let Some(hi) = c.odd.take() {
            c.accumulate(u64::from(hi) << 8);
        }
        fold16(c.acc)
    }

    /// Callers must pass addresses of one family; a mismatch is a bug, not input.
    pub fn pseudo(src: IpAddr, dst: IpAddr, proto: u8, upper_len: usize) -> Checksum {
        debug_assert_eq!(src.is_ipv4(), dst.is_ipv4());
        if let (IpAddr::V4(src), IpAddr::V4(dst)) = (src, dst) {
            // Folding a network-order u32 sums its two 16-bit words.
            return Self {
                acc: u64::from(u32::from(src))
                    + u64::from(u32::from(dst))
                    + u64::from(proto)
                    + u64::from(upper_len as u16),
                odd: None,
            };
        }
        let mut c = Checksum::new();
        for a in [src, dst] {
            match a {
                IpAddr::V4(a) => c.add(&a.octets()),
                IpAddr::V6(a) => c.add(&a.octets()),
            }
        }
        if src.is_ipv4() {
            c.add_u16(u16::from(proto));
            c.add_u16(upper_len as u16);
        } else {
            c.add_u32(upper_len as u32);
            c.add_u32(u32::from(proto));
        }
        c
    }
}

pub fn checksum(data: &[u8]) -> u16 {
    let mut c = Checksum::new();
    c.add(data);
    c.finish()
}

