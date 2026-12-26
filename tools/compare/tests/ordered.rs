//! `wafi_common::ordered::OrderedMap` against indexmap 2 (which it
//! replaced in the WAF's collections): random runs of inserts, adds,
//! lookups, removals (`shift_remove`) and clears over a small key space, so
//! keys repeat, vanish and come back. After every step both agree on the
//! answer, and at the end on the order of every entry.

use indexmap::IndexMap;
use wafi_common::ordered::OrderedMap;
use wafi_compare::{Rng, each, same};

#[derive(Debug, Clone)]
enum Op {
    Insert(String, u32),
    Add(String, u32),
    Get(String),
    GetMut(String, u32),
    Full(String),
    Index(usize),
    Remove(String),
    Clear,
}

fn key(rng: &mut Rng) -> String {
    match rng.u8(..4) {
        0 => wafi_compare::text(rng, 3),
        _ => format!("k{}", rng.usize(..40)),
    }
}

fn ops(rng: &mut Rng) -> Vec<Op> {
    (0..rng.usize(0..300))
        .map(|_| match rng.u8(..20) {
            0..=5 => Op::Insert(key(rng), rng.u32(..)),
            6..=9 => Op::Add(key(rng), rng.u32(..)),
            10..=12 => Op::Get(key(rng)),
            13 => Op::GetMut(key(rng), rng.u32(..)),
            14 => Op::Full(key(rng)),
            15 => Op::Index(rng.usize(..50)),
            16..=18 => Op::Remove(key(rng)),
            _ => Op::Clear,
        })
        .collect()
}

#[test]
fn operations_agree() {
    each(
        "ordered map",
        20_000,
        |rng: &mut Rng, _| ops(rng),
        |ops: &Vec<Op>| {
            let mut ours = OrderedMap::<u32>::default();
            let mut theirs = IndexMap::<String, u32>::new();
            for op in ops {
                match op.clone() {
                    Op::Insert(k, v) => {
                        same("insert", ours.insert(k.clone(), v), theirs.insert(k, v))?
                    }
                    Op::Add(k, v) => {
                        let (ours_v, had) = ours.get_or_insert_with(k.clone(), || v);
                        let theirs_had = theirs.contains_key(&k);
                        let theirs_v = theirs.entry(k).or_insert(v);
                        same("add", (*ours_v, had), (*theirs_v, theirs_had))?;
                    }
                    Op::Get(k) => same("get", ours.get(&k), theirs.get(&k))?,
                    Op::GetMut(k, v) => {
                        let a = ours.get_mut(&k).map(|x| std::mem::replace(x, v));
                        let b = theirs.get_mut(&k).map(|x| std::mem::replace(x, v));
                        same("get_mut", a, b)?
                    }
                    Op::Full(k) => same(
                        "get_full",
                        ours.get_full(&k),
                        theirs.get_full(&k).map(|(i, _, v)| (i, v)),
                    )?,
                    Op::Index(i) => same("get_index", ours.get_index(i), theirs.get_index(i))?,
                    Op::Remove(k) => same(
                        "shift_remove",
                        ours.shift_remove(&k),
                        theirs.shift_remove(&k),
                    )?,
                    Op::Clear => {
                        ours.clear();
                        theirs.clear();
                    }
                }
                same("len", ours.len(), theirs.len())?;
            }
            same(
                "order",
                ours.iter().collect::<Vec<_>>(),
                theirs.iter().collect::<Vec<_>>(),
            )?;
            same(
                "values",
                ours.values().collect::<Vec<_>>(),
                theirs.values().collect::<Vec<_>>(),
            )
        },
    );
}
