//! One live timer per flow; later deadlines reuse the old entry until it is popped. State
//! changes coalesce in a bounded dirty list before heap refresh. Deadline queries include that
//! list, so deferring the refresh cannot make the owner sleep past a live deadline.

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::time::Instant;

use crate::flow::{Flow, Slot, Table};

/// Changed flows between flushes; a full list flushes, so `pending` stays bounded.
const DIRTY_MAX: usize = 64;

fn deadline(slot: &Slot) -> Option<Instant> {
    match slot.flow.as_ref() {
        Some(Flow::Tcp(t)) => t.next_deadline(),
        Some(Flow::TimeWait(t)) => Some(t.expiry),
        _ => None,
    }
}

pub struct Timers {
    heap: BinaryHeap<Reverse<(Instant, u32, u32)>>,
    /// Slots marked since the last flush, each once (`Slot::dirty`).
    dirty: Vec<u32>,
    /// Full rebuilds so far; lets tests assert that a burst of flows leaves them rare.
    #[cfg(test)]
    rebuilds: usize,
}

impl Timers {
    pub fn overhead_bound(slots: usize) -> Option<usize> {
        let high_water = slots.max(16).checked_mul(2)?.checked_add(1)?;
        crate::budget::collection_peak::<Reverse<(Instant, u32, u32)>>(high_water)?
            .checked_add(DIRTY_MAX.checked_mul(std::mem::size_of::<u32>())?)
    }

    pub fn new() -> Timers {
        Timers {
            heap: BinaryHeap::new(),
            dirty: Vec::with_capacity(DIRTY_MAX),
            #[cfg(test)]
            rebuilds: 0,
        }
    }

    /// Defers [`Self::refresh`] of a changed flow to the next [`Self::flush`].
    pub fn mark(&mut self, table: &mut Table, index: u32) {
        if table.slots[index as usize].dirty {
            return;
        }
        if self.dirty.len() == DIRTY_MAX {
            self.flush(table);
        }
        table.slots[index as usize].dirty = true;
        self.dirty.push(index);
    }

    pub fn flush(&mut self, table: &mut Table) {
        while let Some(index) = self.dirty.pop() {
            table.slots[index as usize].dirty = false;
            self.refresh(table, index);
        }
    }

    /// Earliest deadline of the marked flows, which the heap may not cover yet.
    pub fn pending(&self, table: &Table) -> Option<Instant> {
        self.dirty
            .iter()
            .filter_map(|&index| deadline(&table.slots[index as usize]))
            .min()
    }

    pub fn refresh(&mut self, table: &mut Table, index: u32) {
        let slot = &mut table.slots[index as usize];
        let next = deadline(slot);
        if let Some(next) = next
            && slot.scheduled.is_none_or(|old| next < old)
        {
            slot.scheduled = Some(next);
            self.heap.push(Reverse((next, index, slot.generation)));
        }
        // A rebuild walks every slab slot, so it must be paid for by as many pushes as the slab has
        // slots: sizing the bound by live flows made each rebuild after a connection burst O(burst).
        if self.heap.len() > 2 * table.slots.len().max(16) {
            self.rebuild(table);
        }
    }

    #[cfg(feature = "fuzz-checks")]
    pub fn len(&self) -> usize {
        self.heap.len()
    }

    /// The marked list holds exactly the slots flagged dirty, each once, within its bound.
    #[cfg(feature = "fuzz-checks")]
    pub fn check_dirty(&self, table: &Table) {
        assert!(self.dirty.len() <= DIRTY_MAX);
        assert!(
            self.dirty
                .iter()
                .all(|&index| table.slots[index as usize].dirty)
        );
        assert_eq!(
            table.slots.iter().filter(|slot| slot.dirty).count(),
            self.dirty.len()
        );
    }

    pub fn next(&self) -> Option<Instant> {
        self.heap.peek().map(|v| v.0.0)
    }

    pub fn pop_due(&mut self, now: Instant) -> Option<(Instant, u32, u32)> {
        if self.heap.peek().is_some_and(|v| v.0.0 <= now) {
            self.heap.pop().map(|v| v.0)
        } else {
            // A connection burst leaves room for the burst; give it back once the heap is sparse.
            if self.heap.capacity() > 64 && self.heap.len() < self.heap.capacity() / 4 {
                self.heap.shrink_to(self.heap.len() * 2);
            }
            None
        }
    }

    fn rebuild(&mut self, table: &mut Table) {
        #[cfg(test)]
        {
            self.rebuilds += 1;
        }
        self.heap.clear();
        for (index, slot) in table.slots.iter_mut().enumerate() {
            let next = deadline(slot);
            slot.scheduled = next;
            if let Some(next) = next {
                self.heap
                    .push(Reverse((next, index as u32, slot.generation)));
            }
        }
    }
}

