//! Many values looked for in one text at once (Aho-Corasick), so a request with thousands of fields costs about
//! what one with ten does. One value at a time would read the whole text again for each of them.

use std::collections::HashSet;

const NONE: u32 = u32::MAX;

struct Node { byte: u8, child: u32, sibling: u32, fail: u32, value: u32, shorter: u32 }

pub struct Many<'a> {
    nodes: Vec<Node>,
    values: Vec<&'a [u8]>,
    /// The next value with the same beginning, for those longer than HEAD.
    next: Vec<u32>,
    head: usize,
}

/// How much of a value the tree holds. The rest of a longer one is compared where its beginning stands: a tree of a whole
/// article, in every form an app may make of it, would take gigabytes.
const HEAD: usize = 1024;

/// Occurrences that are looked at in one text. An ordinary text of a million characters has far fewer; one made of the
/// user's own values, each inside the next, would take seconds.
const MOST: usize = 8_000_000;

/// What to do after one occurrence. `Longest`: the shorter values that end at the same place say nothing new.
pub enum Next { All, Longest, Stop }

impl<'a> Many<'a> {
    /// A value given twice is reported under its first index only. Empty values are never found.
    pub fn new(values: &[&'a str]) -> Self { Self::by(values, HEAD) }

    fn by(values: &[&'a str], head: usize) -> Self {
        let mut many = Many { nodes: Vec::new(), values: values.iter().map(|v| v.as_bytes()).collect(), next: vec![NONE; values.len()], head };
        let mut long = HashSet::new();
        many.add(0);
        for (index, value) in values.iter().enumerate().filter(|(_, v)| !v.is_empty()) {
            if value.len() > head && !long.insert(*value) { continue; }
            let mut at = 0;
            for byte in value.bytes().take(head) {
                at = many.child(at, byte).unwrap_or_else(|| {
                    let new = many.add(byte);
                    many.nodes[new as usize].sibling = std::mem::replace(&mut many.nodes[at as usize].child, new);
                    new
                });
            }
            let node = &mut many.nodes[at as usize];
            if node.value == NONE {
                node.value = index as u32;
            } else if value.len() > head || many.values[node.value as usize].len() > head {
                many.next[index] = std::mem::replace(&mut node.value, index as u32);
            }
        }
        many.link();
        many
    }

    fn add(&mut self, byte: u8) -> u32 {
        self.nodes.push(Node { byte, child: NONE, sibling: NONE, fail: 0, value: NONE, shorter: NONE });
        self.nodes.len() as u32 - 1
    }

    fn child(&self, of: u32, byte: u8) -> Option<u32> {
        let mut at = self.nodes[of as usize].child;
        while at != NONE {
            let node = &self.nodes[at as usize];
            if node.byte == byte { return Some(at); }
            at = node.sibling;
        }
        None
    }

    fn step(&self, mut at: u32, byte: u8) -> u32 {
        loop {
            if let Some(next) = self.child(at, byte) { return next; }
            if at == 0 { return 0; }
            at = self.nodes[at as usize].fail;
        }
    }

    /// For each node: the longest other beginning of a value that ends the same way, and the nearest whole value there.
    fn link(&mut self) {
        let mut queue = vec![0u32];
        let mut done = 0;
        while let Some(&parent) = queue.get(done) {
            done += 1;
            let mut at = self.nodes[parent as usize].child;
            while at != NONE {
                let fail = if parent == 0 { 0 } else { self.step(self.nodes[parent as usize].fail, self.nodes[at as usize].byte) };
                let ending = &self.nodes[fail as usize];
                let shorter = if ending.value != NONE { fail } else { ending.shorter };
                let node = &mut self.nodes[at as usize];
                (node.fail, node.shorter) = (fail, shorter);
                queue.push(at);
                at = node.sibling;
            }
        }
    }

    /// Calls `found(index of the value, start)` for every occurrence, overlapping ones too, the longest first (of those
    /// longer than HEAD: by their beginnings).
    /// False when there were too many to look at: the caller then refuses, it never skips the rest in silence.
    #[must_use]
    pub fn search(&self, text: &[u8], mut found: impl FnMut(usize, usize) -> Next) -> bool {
        let (mut at, mut seen, most) = (0, 0, MOST.max(text.len() * 4));
        for (i, byte) in text.iter().enumerate() {
            at = self.step(at, *byte);
            let mut ending = if self.nodes[at as usize].value != NONE { at } else { self.nodes[at as usize].shorter };
            while ending != NONE {
                let node = &self.nodes[ending as usize];
                let (mut one, mut longest) = (node.value, false);
                while one != NONE {
                    let index = one as usize;
                    let value = self.values[index];
                    seen += 1 + (value.len() >> 10);
                    if seen > most { return false; }
                    let start = i + 1 - value.len().min(self.head);
                    if value.len() <= self.head || text[start..].starts_with(value) {
                        match found(index, start) {
                            Next::All => {}
                            Next::Longest => longest = true,
                            Next::Stop => return true,
                        }
                    }
                    one = self.next[index];
                }
                if longest { break; }
                ending = node.shorter;
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::find_all;

    #[test]
    fn a_text_made_of_values_inside_values_is_given_up_and_said_so() {
        let nested: Vec<String> = (1..700).map(|n| ")".repeat(n)).collect();
        let values: Vec<&str> = nested.iter().map(String::as_str).collect();
        assert!(!Many::new(&values).search(")".repeat(500_000).as_bytes(), |_, _| Next::All));
    }

    #[test]
    fn it_finds_what_a_search_for_each_value_finds() {
        let mut seed = 7u32;
        let mut next = |n: u32| { seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345); (seed >> 16) % n };
        for _ in 0..400 {
            let mut word = |longest: u32| -> String { (0..next(longest)).map(|_| ["a", "b", "'", "ع"][next(4) as usize]).collect() };
            let text = word(60);
            let mut values: Vec<String> = (0..12).map(|_| word(5)).filter(|v| !v.is_empty()).collect();
            values.sort();
            values.dedup();
            let values: Vec<&str> = values.iter().map(String::as_str).collect();
            let mut got: Vec<(usize, usize)> = Vec::new();
            assert!(Many::by(&values, 1 + next(6) as usize).search(text.as_bytes(), |v, at| { got.push((v, at)); Next::All }));
            got.sort_unstable();
            let want: Vec<(usize, usize)> = values.iter().enumerate().flat_map(|(i, v)| find_all(&text, v).into_iter().map(move |at| (i, at))).collect();
            assert_eq!(got, want, "{text} {values:?}");
        }
    }
}
