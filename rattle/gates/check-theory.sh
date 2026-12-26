#!/bin/bash
# check-theory.sh ANTT: checks, with AnTT alone, what says nothing of the programs: the specs, the theorem and lemmas on lists. ANTT is the program; `upstream/` has to be there.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd) antt=$(realpath "$1")
root=$(cd "$here/../.." && pwd) out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
if command -v cygpath > /dev/null; then root=$(cygpath -m "$root"); fi
mkdir -p "$out/src/crate/proofs"
cp "$here/specs/Lib.antt" "$out/src/specs.antt"
cp "$here/proofs/Theory.antt" "$out/src/crate/proofs/"
cp "$here/../checker/proofs/Buffers.antt" "$out/src/"
echo 'pub mod proofs' > "$out/src/crate.antt"
echo 'pub mod Theory' > "$out/src/crate/proofs.antt"
printf 'pub mod Buffers\npub mod crate\npub mod specs\n' > "$out/src/Lib.antt"
cat > "$out/antt-project.json" <<END
{ "name": "RdisGates", "mounts": { "Rattle.gates": ".", "std": "$root/upstream/antt/lib", "native": "$root/upstream/antt/lib/native" }, "native-extensions": ["nat"] }
END
cd "$out" && "$antt" check --no-cache src
