//! An insertion-ordered map from strings, replacing indexmap (with
//! foldhash) for the WAF's collections: the entries in a `Vec`, in
//! insertion order (which rules observe), each with its key's hash, keyed
//! by [`FastState`] so request keys cannot be chosen to collide. Up to
//! [`SMALL`] entries (most collections) a lookup scans those hashes; past
//! that, an open-addressed table of positions finds them. Removal keeps the
//! order of the rest (indexmap's `shift_remove`) and rebuilds the table,
//! rare as it is (`setvar:!`).

use crate::lru::FastState;

/// The most entries kept without a table.
const SMALL: usize = 8;

/// Values by string key, in insertion order.
#[derive(Clone)]
pub struct OrderedMap<V> {
    /// Keys, their hashes and values, in insertion order.
    entries: Vec<Entry<V>>,
    /// Positions + 1 (0: empty), a power of two long, at most half full;
    /// empty while there are at most `SMALL` entries.
    slots: Vec<u32>,
    state: FastState,
}

#[derive(Clone)]
struct Entry<V> {
    hash: u64,
    key: String,
    value: V,
}

impl<V> Default for OrderedMap<V> {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            slots: Vec::new(),
            state: FastState::default(),
        }
    }
}

impl<V: std::fmt::Debug> std::fmt::Debug for OrderedMap<V> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_map()
            .entries(self.entries.iter().map(|e| (&e.key, &e.value)))
            .finish()
    }
}

impl<V> OrderedMap<V> {
    #[inline]
    fn hash(&self, key: &str) -> u64 {
        self.state.hash_bytes(key.as_bytes())
    }

    /// The position of `key` (hashed to `hash`), if present; else (`Err`)
    /// the empty slot of the table it would go in, if there is a table
    /// with room for one more.
    #[inline]
    fn find(&self, key: &str, hash: u64) -> Result<usize, Option<usize>> {
        if self.slots.is_empty() {
            return self
                .entries
                .iter()
                .position(|e| e.hash == hash && e.key == key)
                .ok_or(None);
        }
        let mask = self.slots.len() - 1;
        let mut slot = hash as usize & mask;
        loop {
            match self.slots[slot] {
                0 if (self.entries.len() + 1) * 2 <= self.slots.len() => return Err(Some(slot)),
                0 => return Err(None),
                n => {
                    let entry = &self.entries[n as usize - 1];
                    if entry.hash == hash && entry.key == key {
                        return Ok(n as usize - 1);
                    }
                }
            }
            slot = (slot + 1) & mask;
        }
    }

    /// Add an entry `find` did not find, into `slot` if it gave one.
    #[inline]
    fn push(&mut self, entry: Entry<V>, slot: Option<usize>) {
        self.entries.push(entry);
        let n = self.entries.len();
        match slot {
            Some(slot) => self.slots[slot] = n as u32,
            None if n <= SMALL && self.slots.is_empty() => {}
            None => self.rebuild((n * 2).next_power_of_two()),
        }
    }

    /// The position of `key`, if present.
    #[inline]
    fn position(&self, key: &str) -> Option<usize> {
        if self.entries.is_empty() {
            return None;
        }
        self.find(key, self.hash(key)).ok()
    }

    fn rebuild(&mut self, size: usize) {
        self.slots.clear();
        self.slots.resize(size, 0);
        let mask = size - 1;
        for (i, entry) in self.entries.iter().enumerate() {
            let mut slot = entry.hash as usize & mask;
            while self.slots[slot] != 0 {
                slot = (slot + 1) & mask;
            }
            self.slots[slot] = i as u32 + 1;
        }
    }

    /// The number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Remove every entry, keeping the memory.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.slots.iter_mut().for_each(|s| *s = 0);
    }

    /// `key`'s value.
    pub fn get(&self, key: &str) -> Option<&V> {
        self.position(key).map(|i| &self.entries[i].value)
    }

    /// `key`'s value, to change.
    pub fn get_mut(&mut self, key: &str) -> Option<&mut V> {
        self.position(key).map(|i| &mut self.entries[i].value)
    }

    /// `key`'s position and value.
    pub fn get_full(&self, key: &str) -> Option<(usize, &V)> {
        self.position(key).map(|i| (i, &self.entries[i].value))
    }

    /// The entry at `position` in insertion order.
    pub fn get_index(&self, position: usize) -> Option<(&String, &V)> {
        self.entries.get(position).map(|e| (&e.key, &e.value))
    }

    /// Set `key` to `value`: in its place if present (returning the old
    /// value), else last.
    pub fn insert(&mut self, key: String, value: V) -> Option<V> {
        let hash = self.hash(&key);
        match self.find(&key, hash) {
            Ok(i) => Some(std::mem::replace(&mut self.entries[i].value, value)),
            Err(slot) => {
                self.push(Entry { hash, key, value }, slot);
                None
            }
        }
    }

    /// `key`'s value, made by `make` (and placed last) if absent; whether
    /// it was there.
    pub fn get_or_insert_with(&mut self, key: String, make: impl FnOnce() -> V) -> (&mut V, bool) {
        let hash = self.hash(&key);
        let had = match self.find(&key, hash) {
            Ok(i) => Some(i),
            Err(slot) => {
                let value = make();
                self.push(Entry { hash, key, value }, slot);
                None
            }
        };
        match had {
            Some(i) => (&mut self.entries[i].value, true),
            None => (&mut self.entries.last_mut().expect("pushed").value, false),
        }
    }

    /// Remove `key`, the entries after it moving up one.
    pub fn shift_remove(&mut self, key: &str) -> Option<V> {
        let i = self.position(key)?;
        let entry = self.entries.remove(i);
        if !self.slots.is_empty() {
            self.rebuild(self.slots.len());
        }
        Some(entry.value)
    }

    /// Keys and values in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = (&String, &V)> {
        self.entries.iter().map(|e| (&e.key, &e.value))
    }

    /// Values in insertion order.
    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.entries.iter().map(|e| &e.value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_insertion_order_through_everything() {
        let mut map = OrderedMap::default();
        for i in 0..1000 {
            assert_eq!(map.insert(format!("k{i}"), i), None);
        }
        assert_eq!(map.insert("k5".into(), 50), Some(5));
        assert_eq!(map.get("k5"), Some(&50));
        assert_eq!(map.get_full("k999"), Some((999, &999)));
        assert_eq!(map.get_index(5), Some((&"k5".to_string(), &50)));
        assert_eq!(map.shift_remove("k3"), Some(3));
        assert_eq!(map.shift_remove("k3"), None);
        assert_eq!(map.get_full("k4"), Some((3, &4)));
        assert_eq!(map.len(), 999);
        let (v, had) = map.get_or_insert_with("new".into(), || 7);
        assert_eq!((*v, had), (7, false));
        let (v, had) = map.get_or_insert_with("k0".into(), || 7);
        assert_eq!((*v, had), (0, true));
        let keys: Vec<&String> = map.iter().map(|(k, _)| k).collect();
        let first: Vec<&str> = keys[..4].iter().map(|k| k.as_str()).collect();
        assert_eq!(first, ["k0", "k1", "k2", "k4"]);
        assert_eq!(keys.last().map(|k| k.as_str()), Some("new"));
        map.clear();
        assert_eq!((map.len(), map.get("k0")), (0, None));
        map.insert("again".into(), 1);
        assert_eq!(map.get("again"), Some(&1));
        assert_eq!(OrderedMap::<u8>::default().get("x"), None);
        // Without a table (at most SMALL entries) too.
        let mut small = OrderedMap::default();
        for i in 0..SMALL {
            small.insert(format!("s{i}"), i);
        }
        assert!(small.slots.is_empty());
        assert_eq!(small.shift_remove("s1"), Some(1));
        assert_eq!(small.get_full("s2"), Some((1, &2)));
        small.insert("s1".into(), 1);
        small.insert("s9".into(), 9);
        assert!(!small.slots.is_empty());
        assert_eq!(small.get_full("s1"), Some((SMALL - 1, &1)));
        assert_eq!(small.get("s9"), Some(&9));
    }
}
