//! A counter many cores add to on every request without fighting over one
//! cache line: one slot per thread (by a hash of its id), summed on read.

use std::sync::atomic::{AtomicU64, Ordering};

const SLOTS: usize = 64;

#[repr(align(128))]
#[derive(Default)]
struct Slot(AtomicU64);

pub struct Sharded {
    slots: Box<[Slot]>,
}

impl Default for Sharded {
    fn default() -> Self {
        Self {
            slots: (0..SLOTS).map(|_| Slot::default()).collect(),
        }
    }
}

fn slot() -> usize {
    thread_local! {
        static SLOT: usize = {
            use std::hash::BuildHasher;
            std::collections::hash_map::RandomState::new().hash_one(std::thread::current().id())
                as usize
                % SLOTS
        };
    }
    SLOT.with(|s| *s)
}

impl Sharded {
    pub fn add(&self, n: u64) {
        self.slots[slot()].0.fetch_add(n, Ordering::Relaxed);
    }

    pub fn total(&self) -> u64 {
        self.slots.iter().map(|s| s.0.load(Ordering::Relaxed)).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn threads_add_up() {
        let c = std::sync::Arc::new(Sharded::default());
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let c = c.clone();
                std::thread::spawn(move || {
                    for _ in 0..1000 {
                        c.add(1);
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(c.total(), 8000);
    }
}
