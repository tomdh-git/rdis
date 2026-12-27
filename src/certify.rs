// Finds the gates of one block together with evidence that they are exactly right, for the proven checker (rattle/gates) to check.
//
// A gate of a block is an edge that every way from the entry to it takes. The evidence is
//   * a level for each node, which rises only along a gate and by one, so no way gets past a gate without taking it;
//   * two ways to the block that share no edge but the gates, so for any other edge one of the two does without it;
//   * a color for each edge (1 or 2: only on that way), so that sharing can be checked in one pass.
//
// The two ways are a flow of two units, where an edge holds one unit unless it is a gate. Starting at the entry, the search grows
// the region that a second unit can still reach. When it stops short of the block, the one edge of the first way that leaves the
// region is a gate, and the search goes on behind it. Each edge is looked at twice at most.
use super::dom::group;

const NONE: u32 = u32::MAX;

#[derive(Debug, Default, PartialEq)]
pub struct Certificate { pub gates: Vec<u32>, pub level: Vec<u32>, pub color: Vec<u32>, pub one: Vec<u32>, pub two: Vec<u32> }

// The edges of a graph with nodes 0..n, grouped by where they start and where they end. One is enough for all blocks of a function.
pub struct Graph { n: usize, pub from: Vec<u32>, pub to: Vec<u32>, soff: Vec<u32>, sadj: Vec<u32>, poff: Vec<u32>, padj: Vec<u32> }

impl Graph {
    pub fn new(n: usize, edges: &[(u32, u32)]) -> Graph {
        let (soff, sadj) = group(n, edges.iter().map(|e| e.0));
        let (poff, padj) = group(n, edges.iter().map(|e| e.1));
        Graph { n, from: edges.iter().map(|e| e.0).collect(), to: edges.iter().map(|e| e.1).collect(), soff, sadj, poff, padj }
    }
    fn out(&self, v: u32) -> &[u32] { &self.sadj[self.soff[v as usize] as usize..self.soff[v as usize + 1] as usize] }
    fn into(&self, v: u32) -> &[u32] { &self.padj[self.poff[v as usize] as usize..self.poff[v as usize + 1] as usize] }

    // None if the block can't be reached.
    pub fn certify(&self, entry: u32, block: u32) -> Option<Certificate> {
        let (from, to) = (&self.from, &self.to);
        // the first way, by a breadth-first search
        let mut how = vec![NONE; self.n];
        let mut seen = vec![false; self.n];
        let mut queue = Vec::with_capacity(self.n);
        seen[entry as usize] = true;
        queue.push(entry);
        let mut at = 0;
        while at < queue.len() && !seen[block as usize] {
            for &e in self.out(queue[at]) {
                let v = to[e as usize];
                if !seen[v as usize] { seen[v as usize] = true; how[v as usize] = e; queue.push(v); }
            }
            at += 1;
        }
        if !seen[block as usize] { return None; }
        let mut first = vec![];
        let mut v = block;
        while v != entry { let e = how[v as usize]; first.push(e); v = from[e as usize]; }
        first.reverse();

        let mut flow = vec![0u8; from.len()];
        for &e in &first { flow[e as usize] = 1; }
        let mut level = vec![NONE; self.n];
        let mut gates: Vec<u32> = vec![];
        let mut source = entry;
        let mut next = 0; // the edges of `first` before this one start in regions that are done
        while source != block {
            let k = gates.len() as u32;
            queue.clear();
            queue.push(source);
            level[source as usize] = k;
            let mut at = 0;
            let mut found = false;
            // `how` tells how the second unit got here: an edge, taken forwards if it ends here, or else backwards
            'grow: while at < queue.len() {
                let u = queue[at];
                at += 1;
                for &e in self.out(u) {
                    let v = to[e as usize];
                    if level[v as usize] == NONE && flow[e as usize] == 0 { level[v as usize] = k; how[v as usize] = e; queue.push(v); if v == block { found = true; break 'grow; } }
                }
                for &e in self.into(u) {
                    let v = from[e as usize];
                    if level[v as usize] == NONE && flow[e as usize] == 1 { level[v as usize] = k; how[v as usize] = e; queue.push(v); }
                }
            }
            // the end of this stretch: the block, or the start of the next gate
            let (gate, end) = if found { (NONE, block) } else {
                while level[to[first[next] as usize] as usize] != NONE { next += 1; }
                (first[next], from[first[next] as usize])
            };
            let mut v = end;
            while v != source {
                let e = how[v as usize] as usize;
                if to[e] == v && flow[e] == 0 { flow[e] = 1; v = from[e]; } else { flow[e] = 0; v = to[e]; }
            }
            if found { break; }
            flow[gate as usize] = 2;
            gates.push(gate);
            source = to[gate as usize];
        }
        // the block, and all that no region has: a level may fall along any edge
        for l in &mut level { if *l == NONE { *l = gates.len() as u32; } }

        // split the two units into two ways
        let mut color = vec![0u32; from.len()];
        let mut ways = [vec![], vec![]];
        for (i, way) in ways.iter_mut().enumerate() {
            let mut u = entry;
            while u != block {
                let e = *self.out(u).iter().find(|e| flow[**e as usize] > 0)?;
                flow[e as usize] -= 1;
                color[e as usize] = i as u32 + 1;
                way.push(e);
                u = to[e as usize];
            }
        }
        for &g in &gates { color[g as usize] = 0; }
        let [one, two] = ways;
        Some(Certificate { gates, level, color, one, two })
    }
}

// What the proven checker reads: see IsRight in rattle/gates/specs/Lib.antt.
pub fn request(g: &Graph, entry: u32, block: u32, c: &Certificate) -> Vec<u8> {
    let parts: [&[u32]; 7] = [&g.from, &g.to, &c.gates, &c.level, &c.color, &c.one, &c.two];
    let total = 8 + parts.iter().map(|p| p.len()).sum::<usize>();
    let head = [total as u32, g.from.len() as u32, c.level.len() as u32, c.gates.len() as u32, c.one.len() as u32, c.two.len() as u32, entry, block];
    let mut bytes = Vec::with_capacity(total * 4);
    for n in head.iter().chain(parts.into_iter().flatten()) { bytes.extend_from_slice(&n.to_le_bytes()); }
    bytes
}

// The proven checker's `check`, in Rust, to compare the two in tests.
#[cfg(test)]
pub fn check(g: &Graph, entry: u32, block: u32, c: &Certificate) -> bool {
    let level = |v: u32| c.level.get(v as usize).copied();
    let gate_at = |l: u32| c.gates.get(l as usize).copied();
    let leads = |way: &[u32]| {
        let mut at = entry;
        for &e in way { if g.from.get(e as usize) != Some(&at) { return false; } at = g.to[e as usize]; }
        at == block
    };
    let painted = |way: &[u32], mine: u32| way.iter().all(|&e| c.color.get(e as usize) == Some(&mine) || g.from.get(e as usize).and_then(|u| gate_at(level(*u)?)) == Some(e));
    let rises = |e: usize| match (level(g.from[e]), level(g.to[e])) { (Some(l), Some(h)) => h <= l || h - l == 1 && gate_at(l) == Some(e as u32), _ => false };
    level(entry) == Some(0) && level(block).is_some_and(|h| c.gates.len() <= h as usize) && (0..g.from.len()).all(rises)
        && leads(&c.one) && leads(&c.two) && painted(&c.one, 1) && painted(&c.two, 2)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reach(n: usize, edges: &[(u32, u32)], entry: u32, skip: usize) -> Vec<bool> {
        let mut seen = vec![false; n];
        let mut stack = vec![entry];
        seen[entry as usize] = true;
        while let Some(u) = stack.pop() {
            for (i, e) in edges.iter().enumerate() { if i != skip && e.0 == u && !seen[e.1 as usize] { seen[e.1 as usize] = true; stack.push(e.1); } }
        }
        seen
    }

    // The Rattle program gives the same answer.
    #[cfg(all(windows, target_arch = "x86_64"))]
    fn agree(g: &Graph, entry: u32, block: u32, c: &Certificate) {
        use super::super::proven::{check as ask, Verdict};
        let want = if check(g, entry, block, c) { Verdict::Proven } else { Verdict::Refused };
        assert_eq!(ask(&request(g, entry, block, c)), want, "{c:?}");
    }
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    fn agree(_: &Graph, _: u32, _: u32, _: &Certificate) {}

    #[test]
    fn a_large_graph_and_one_too_large() {
        use super::super::proven::{check as ask, Verdict};
        // a chain of diamonds, whose joining edges are all gates
        let chain = |k: u32| (0..k).flat_map(|i| { let v = i * 4; [(v, v + 1), (v, v + 2), (v + 1, v + 3), (v + 2, v + 3), (v + 3, v + 4)] }).collect::<Vec<_>>();
        for k in [5000, 20000] {
            let edges = chain(k);
            let g = Graph::new(k as usize * 4 + 1, &edges);
            let c = g.certify(0, k * 4).unwrap();
            assert_eq!(c.gates.len(), k as usize);
            assert!(check(&g, 0, k * 4, &c));
            let start = std::time::Instant::now();
            let verdict = ask(&request(&g, 0, k * 4, &c));
            eprintln!("{} edges: {verdict:?} in {:?}", edges.len(), start.elapsed());
            if k == 20000 { assert!(matches!(verdict, Verdict::Unchecked(_))); } else if cfg!(all(windows, target_arch = "x86_64")) { assert_eq!(verdict, Verdict::Proven); }
        }
    }

    #[test]
    fn certificates_are_exact_and_changes_are_refused() {
        let mut x = 0x2545_F491_4F6C_DD1Du64;
        let mut r = |k: u32| { x ^= x << 13; x ^= x >> 7; x ^= x << 17; ((x >> 11) % k as u64) as u32 };
        let (mut asked, mut refused, mut kept) = (0, 0, 0);
        for _ in 0..6000 {
            let n = 1 + r(16);
            let wild = [5, 30, 100][r(3) as usize];
            let mut edges = vec![];
            for u in 0..n { for _ in 0..[0, 1, 1, 2, 2, 2, 5][r(7) as usize] { let v = if r(100) < wild { r(n) } else { u + 1 + r(3) }; if v < n { edges.push((u, v)); } } }
            let entry = if r(4) == 0 { r(n) } else { 0 };
            let without: Vec<Vec<bool>> = (0..=edges.len()).map(|e| reach(n as usize, &edges, entry, e)).collect();
            let g = Graph::new(n as usize, &edges);
            for b in 0..n {
                let c = g.certify(entry, b);
                assert_eq!(c.is_some(), without[edges.len()][b as usize]);
                let Some(mut c) = c else { continue };
                asked += 1;
                assert!(check(&g, entry, b, &c), "{edges:?} {entry} {b} {c:?}");
                agree(&g, entry, b, &c);
                let want: Vec<u32> = (0..edges.len()).filter(|e| !without[*e][b as usize]).map(|e| e as u32).collect();
                let mut got = c.gates.clone(); got.sort();
                assert_eq!(got, want);
                // whatever is changed, the check only passes if the gates are still exact
                match r(5) {
                    0 => { if c.gates.is_empty() { continue; } c.gates.remove(r(c.gates.len() as u32) as usize); }
                    1 => c.gates.push(r(edges.len() as u32 + 1)),
                    2 => { let i = r(n) as usize; c.level[i] = r(4); }
                    3 => { if edges.is_empty() { continue; } let i = r(edges.len() as u32) as usize; c.color[i] = r(3); }
                    _ => { if c.one.is_empty() { continue; } let i = r(c.one.len() as u32) as usize; c.one[i] = r(edges.len() as u32); }
                }
                agree(&g, entry, b, &c);
                if check(&g, entry, b, &c) { kept += 1; let mut got = c.gates.clone(); got.sort(); assert_eq!(got, want); } else { refused += 1; }
            }
        }
        assert!(asked > 20000 && refused > 5000, "{asked} {refused} {kept}");
    }
}
