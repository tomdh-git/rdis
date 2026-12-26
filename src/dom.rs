// Dominators of a graph with nodes 0..n, and for each node the one edge (if any) that every path into it has to take.
//
// An edge u->v is on every path from the entry to b exactly when v dominates b and every other reachable edge into v comes from a node that v
// itself dominates (a way back round a loop). So one tree answers what would otherwise take a search of the whole graph for each edge.
pub const NONE: u32 = u32::MAX;

pub struct Dom {
    pub idom: Vec<u32>, // immediate dominator; the entry's is itself, an unreachable node's is NONE
    pub only: Vec<u32>, // the edge whose removal cuts the node off, or NONE
    first: Vec<u32>,    // preorder number in the dominator tree
    size: Vec<u32>,     // nodes in the node's subtree
}

impl Dom {
    pub fn new(n: usize, entry: Option<u32>, edges: &[(u32, u32)]) -> Dom {
        let mut d = Dom { idom: vec![NONE; n], only: vec![NONE; n], first: vec![0; n], size: vec![1; n] };
        let Some(entry) = entry else { return d };
        let (soff, sadj) = group(n, edges.iter().map(|e| e.0));
        let (poff, padj) = group(n, edges.iter().map(|e| e.1));
        // postorder numbers, by an iterative depth-first search
        let mut num = vec![NONE; n];
        let mut order: Vec<u32> = Vec::with_capacity(n);
        let mut seen = vec![false; n];
        let mut stack = vec![(entry, soff[entry as usize])];
        seen[entry as usize] = true;
        while let Some(top) = stack.last_mut() {
            let v = top.0;
            if top.1 == soff[v as usize + 1] { num[v as usize] = order.len() as u32; order.push(v); stack.pop(); continue; }
            let w = edges[sadj[top.1 as usize] as usize].1;
            top.1 += 1;
            if !seen[w as usize] { seen[w as usize] = true; stack.push((w, soff[w as usize])); }
        }
        // immediate dominators (Cooper, Harvey, Kennedy)
        d.idom[entry as usize] = entry;
        let inner = &order[..order.len() - 1];
        loop {
            let mut changed = false;
            for &v in inner.iter().rev() {
                let mut new = NONE;
                for &e in &padj[poff[v as usize] as usize..poff[v as usize + 1] as usize] {
                    let mut p = edges[e as usize].0;
                    if d.idom[p as usize] == NONE { continue; }
                    if new == NONE { new = p; continue; }
                    while p != new {
                        while num[p as usize] < num[new as usize] { p = d.idom[p as usize]; }
                        while num[new as usize] < num[p as usize] { new = d.idom[new as usize]; }
                    }
                }
                if d.idom[v as usize] != new { d.idom[v as usize] = new; changed = true; }
            }
            if !changed { break; }
        }
        // number the tree so that a subtree is a range: a dominator comes after what it dominates in postorder
        for &v in inner { let s = d.size[v as usize]; d.size[d.idom[v as usize] as usize] += s; }
        let mut next = vec![1u32; n];
        for &v in inner.iter().rev() {
            let p = d.idom[v as usize] as usize;
            d.first[v as usize] = d.first[p] + next[p];
            next[p] += d.size[v as usize];
        }
        for &v in inner {
            let mut ways = padj[poff[v as usize] as usize..poff[v as usize + 1] as usize].iter().filter(|e| {
                let p = edges[**e as usize].0;
                num[p as usize] != NONE && !d.dominates(v, p)
            });
            if let (Some(e), None) = (ways.next(), ways.next()) { d.only[v as usize] = *e; }
        }
        d
    }

    // Does every path to `b` pass through `a`? False if `b` is unreachable.
    pub fn dominates(&self, a: u32, b: u32) -> bool {
        let (a, b) = (a as usize, b as usize);
        self.idom[a] != NONE && self.idom[b] != NONE && self.first[a] <= self.first[b] && self.first[b] - self.first[a] < self.size[a]
    }

    // The edges that every path to `b` takes, from the last to the first.
    pub fn cut_edges(&self, b: u32) -> impl Iterator<Item = usize> + '_ {
        let mut v = b;
        std::iter::from_fn(move || {
            let p = self.idom[v as usize];
            if p == NONE || p == v { return None; }
            let e = self.only[v as usize];
            v = p;
            Some(e)
        }).filter(|e| *e != NONE).map(|e| e as usize)
    }
}

// Edge numbers grouped by a node: those of node v are adj[off[v]..off[v + 1]].
pub fn group(n: usize, keys: impl Iterator<Item = u32> + Clone) -> (Vec<u32>, Vec<u32>) {
    let mut off = vec![0u32; n + 1];
    for k in keys.clone() { off[k as usize + 1] += 1; }
    for v in 0..n { off[v + 1] += off[v]; }
    let mut next = off.clone();
    let mut adj = vec![0u32; off[n] as usize];
    for (e, k) in keys.enumerate() { adj[next[k as usize] as usize] = e as u32; next[k as usize] += 1; }
    (off, adj)
}
