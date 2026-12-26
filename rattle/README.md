# The proven core

| Folder | What it is | State |
|---|---|---|
| `gates/` | The Rattle crate that checks that a list of gates is exactly right | The theorem is checked; the program's own proofs are in progress |
| `windows/` | Runs a Rattle program inside a Windows process, with no WSL | Works: it runs one of Rattle's own examples |
| `ci/` | Builds the Rattle compiler on GitHub, in parts that go on from each other | Works: the compiler takes about 4 hours, once |
| `antt-windows/` | A patch that lets AnTT, the proof checker, run on Windows | Works; unofficial |

## How gates are proved

A gate of a block is an edge that every way from the function's entry to the block takes. A fast search finds them and is not trusted. It has to give a certificate with each answer:

- a level for each block, which rises only along a gate, and by one;
- two ways to the block that share no edge but the gates;
- a color for each edge, so that this can be seen in one pass over each way.

The contract of `check` in `gates/src/lib.rt` is that if it says yes, the gates are exactly the necessary edges: `Exact` in `gates/specs/Lib.antt`. `gates/proofs/Theory.antt` has the mathematics behind that.

So the search can stay in Rust, and only the checker has to be Rattle.

What this doesn't cover: whether the control-flow graph is right. That rests on the decoder (iced-x86) and on how rdis finds jump tables.

## Checking the theorems

Put a checkout of [anthropics/rattle](https://github.com/anthropics/rattle) in `upstream/`, and build AnTT there. On Windows, first apply `antt-windows/antt-windows.patch`. Then:

    bash rattle/gates/check-theory.sh ANTT
