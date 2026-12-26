# The proven core

| Folder | What it is | State |
|---|---|---|
| `theory/` | Theorems on gates and dominators, in AnTT | Checked |
| `gates/` | The Rattle crate that checks a certificate of gates | The check of the levels is written and proved; the other checks are not written yet |
| `windows/` | Runs a Rattle program inside a Windows process, with no WSL | Tested with small stand-in programs, not with one of Rattle's yet |
| `ci/` | Builds the Rattle compiler on GitHub, in parts that go on from each other | Works: the compiler takes about 4 hours, once |
| `antt-windows/` | A patch that lets AnTT, the proof checker, run on Windows | Works; unofficial |

## How gates are proved

A gate of a block is an edge that every way from the function's entry to the block takes. A fast search finds them and is not trusted. It has to give a certificate with each answer:

- a level for each block, which rises only along a gate, and by one;
- two ways to the block that share no edge but the gates.

`theory/src/Gates.antt` proves that the gates of an answer with such a certificate are exactly the necessary edges, and `theory/src/Checked.antt` says it of the arrays that the program reads: `gates_are_exact`. Checking an answer takes one pass over each array.

So the search can stay in Rust, and only the checker has to be Rattle.

What this doesn't cover: whether the control-flow graph is right. That rests on the decoder (iced-x86) and on how rdis finds jump tables.

## Checking the theorems

Put a checkout of [anthropics/rattle](https://github.com/anthropics/rattle) in `upstream/`, and build AnTT there. On Windows, first apply `antt-windows/antt-windows.patch`. Then, in `theory/`:

    antt check --no-cache src
