#!/bin/bash
# bootstrap.sh RATTLE: builds the Rattle compiler as build/rattle in the checkout RATTLE (the folder that has rattle/ and antt/).
#
# It is upstream's bootstrap.sh, stopped after stage 2, the first compiler with the prover. A run that is cut off goes on from
# where it was: what is finished is marked under build/ci, or in stage 0's own work folder. No proof depends on this script.

set -euo pipefail
cd "$1/rattle"
source bootstrap/steps.sh

marks=$PWD/build/ci
mkdir -p "$marks" build/stage{1,2}
export ANTT_CACHE_DIR=$PWD/build/stage1/antt-cache

once() {
  [ ! -e "$marks/$1" ] || { echo "$1: already done"; return 0; }
  echo "$1: started at $(date -u +%T)"
  "${@:2}"
  touch "$marks/$1"
  echo "$1: finished at $(date -u +%T)"
}

# Upstream's `step`, but a crate's finished file is kept, and only a few crates are compiled at once.
step() {
  local output=$2/$(name "$3").$4 mark=$marks/$(basename "$2").$(name "$3").$4 slot lock=
  if [ "$4" != link ] && [ -e "$mark" ]; then return 0; fi
  if [ "$4" = object ]; then
    while [ -z "$lock" ]; do
      for ((slot = 0; slot < ${OBJECT_JOBS:-3}; slot++)); do
        exec {lock}> "$marks/slot$slot"
        if flock --nonblock "$lock"; then break; fi
        exec {lock}>&-
        lock=
      done
      [ -n "$lock" ] || sleep 1
    done
  fi
  "$1" "$4" --library-crates core,os,access,heap,global,alloc,std --crate-name "$(name "$3")" --output "$output" "${@:5}"
  if [ "$4" != link ]; then touch "$mark"; fi
  if [ -n "$lock" ]; then exec {lock}>&-; fi
}

once stage0-antt build_antt
once stage0-sources generate_sources
once stage0-mounts bootstrap/mounts/generate.sh
once stage1 compile_with_antt build/stage1/bootstrap
once stage2-crates compile_with_prover build/stage1/bootstrap build/stage2
once stage2-image build_image
once stage2-link link build/stage1/bootstrap build/stage2 rattle --image "$image"
install build/stage2/rattle build/rattle
sha256sum build/rattle
