#!/bin/bash -eu
# Build every cargo-fuzz crate of the workspace (each rtc-* crate with a fuzz/ directory) and
# copy its targets, with their checked-in seeds, to $OUT.
cd "$SRC/rtc"

for fuzz_dir in rtc-*/fuzz; do
  crate_dir=$(dirname "$fuzz_dir")
  crate=${crate_dir#rtc-}
  (
    cd "$fuzz_dir"
    cargo fuzz build -O --debug-assertions
    for target in $(cargo fuzz list); do
      cp "target/x86_64-unknown-linux-gnu/release/$target" "$OUT/${crate}_$target"
      if [ -d "seeds/$target" ]; then
        (cd "seeds/$target" && zip -qr "$OUT/${crate}_${target}_seed_corpus.zip" .)
      fi
    done
  )
done
