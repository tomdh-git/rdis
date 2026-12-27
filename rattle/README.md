# The proven core

| Folder | What it is | State |
|---|---|---|
| `gates/` | The Rattle crate that checks that a list of gates is exactly right | Proved |
| `checker/` | The program around it, which reads requests and writes answers. `rdis.exe` has it inside, as `checker/checker.elf` | Proved |
| `windows/` | Runs a Rattle program inside a Windows process, with no WSL | Works; tested, not proved |
| `ci/` | Builds the Rattle compiler on GitHub, in parts that go on from each other | Works: the compiler takes about 4 hours, once |
| `antt-windows/` | A patch that lets AnTT, the proof checker, run on Windows | Works; unofficial |

## How gates are proved

A gate of a block is an edge that every way from the function's entry to the block takes. A fast search finds them and is not trusted. It has to give a certificate with each answer:

- a level for each block, which rises only along a gate, and by one;
- two ways to the block that share no edge but the gates;
- a color for each edge, so that this can be seen in one pass over each way.

The contract of `check` in `gates/src/lib.rt` is that if it says yes, the gates are exactly the necessary edges: `Exact` in `gates/specs/Lib.antt`. `gates/proofs/Theory.antt` has the mathematics behind that.

So the search can stay in Rust (`src/certify.rs`), and only the checker has to be Rattle. If the checker can't run, or the function is too large for it, rdis answers from its dominator tree and says `not checked`.

The contract of the whole program is `Serving` in `checker/specs/Lib.antt`: it only reads its input and writes its output, and each 1 that it writes answers one whole request whose gates are exact.

What this doesn't cover:

- whether the control-flow graph is right, which rests on the decoder (iced-x86) and on how rdis finds jump tables;
- the loader in `windows/`, and the Rust that packs the request and reads the answer;
- Rattle itself: its compiler's own guarantees and what they assume.

## Changing the checker

Push, and let GitHub prove and build it. The run's notes show the errors, or else the new program as compressed text; it is also in the artifact `rattle-core`. Put it at `checker/checker.elf`. A run fails if that file isn't the program that it has just proved.

## Checking the theorems

Put a checkout of [anthropics/rattle](https://github.com/anthropics/rattle) in `upstream/`, and build AnTT there. On Windows, first apply `antt-windows/antt-windows.patch`. Then:

    bash rattle/gates/check-theory.sh ANTT
