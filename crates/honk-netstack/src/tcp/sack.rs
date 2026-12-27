//! Receiver-side out-of-order range table and RFC 2018 block selection.

pub const MAX_RANGES: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Range {
    start: u32,
    end: u32,
    /// Recency of the last segment that touched this range.
    touched: u32,
    /// Tick of the last ACK that reported it, for rotation among surplus ranges.
    reported: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Insert {
    Added,
    /// Entirely inside an existing range; the segment is a duplicate.
    Duplicate,
    /// A new disjoint range would exceed [`MAX_RANGES`].
    Full,
}

#[derive(Default)]
pub struct OooTable {
    ranges: Vec<Range>,
    clock: u32,
}

impl OooTable {
    pub(super) fn overhead_bound() -> Option<usize> {
        crate::budget::collection_peak::<Range>(MAX_RANGES)
    }

    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.ranges.len()
    }

    pub fn insert(&mut self, start: u32, end: u32) -> Insert {
        use super::seq::{le, lt, max, min};
        if let Some(r) = self
            .ranges
            .iter_mut()
            .find(|r| le(r.start, start) && le(end, r.end))
        {
            self.clock = self.clock.wrapping_add(1);
            r.touched = self.clock;
            return Insert::Duplicate;
        }
        let first = self.ranges.partition_point(|r| lt(r.end, start));
        let mut last = first;
        let (mut left, mut right) = (start, end);
        while last < self.ranges.len() && le(self.ranges[last].start, right) {
            left = min(left, self.ranges[last].start);
            right = max(right, self.ranges[last].end);
            last += 1;
        }
        if first == last && self.ranges.len() == MAX_RANGES {
            return Insert::Full;
        }
        self.ranges.drain(first..last);
        self.clock = self.clock.wrapping_add(1);
        self.ranges.insert(
            first,
            Range {
                start: left,
                end: right,
                touched: self.clock,
                reported: 0,
            },
        );
        Insert::Added
    }

    /// Drops every range reached by `rcv_nxt` and returns the advanced edge.
    pub fn advance(&mut self, mut rcv_nxt: u32) -> u32 {
        while let Some(r) = self.ranges.first() {
            if !super::seq::le(r.start, rcv_nxt) {
                break;
            }
            rcv_nxt = super::seq::max(rcv_nxt, r.end);
            self.ranges.remove(0);
        }
        // A reordering episode ends with an empty table; an idle flow keeps no range storage.
        if self.ranges.is_empty() {
            self.ranges.shrink_to_fit();
        }
        rcv_nxt
    }

    /// First block holds the most recently touched range; the rest rotate through the
    /// ranges reported least recently, so with more ranges than slots every one is
    /// eventually reported (RFC 2018 §4).
    pub fn blocks(&self, slots: usize) -> crate::wire::tcp::SackBlocks {
        let mut out = crate::wire::tcp::SackBlocks::new();
        if slots == 0 || self.ranges.is_empty() {
            return out;
        }
        let newest = (0..self.ranges.len())
            .max_by_key(|&i| self.ranges[i].touched)
            .unwrap_or(0);
        let mut indices = [0usize; MAX_RANGES];
        let mut len = 0;
        for i in 0..self.ranges.len() {
            if i != newest {
                indices[len] = i;
                len += 1;
            }
        }
        indices[..len].sort_unstable_by_key(|&i| {
            (
                self.ranges[i].reported,
                std::cmp::Reverse(self.ranges[i].touched),
            )
        });
        len = len.min(slots - 1);
        indices[..len].sort_unstable_by_key(|&i| std::cmp::Reverse(self.ranges[i].touched));
        for i in std::iter::once(newest).chain(indices[..len].iter().copied()) {
            out.push(self.ranges[i].start, self.ranges[i].end);
        }
        out
    }

    pub fn reported(&mut self, blocks: &crate::wire::tcp::SackBlocks) {
        self.clock = self.clock.wrapping_add(1);
        for r in &mut self.ranges {
            if blocks.as_slice().contains(&(r.start, r.end)) {
                r.reported = self.clock;
            }
        }
    }
}

