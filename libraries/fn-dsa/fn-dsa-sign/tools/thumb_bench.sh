#!/bin/sh
# Run from the crate with rust-src, Unicorn 2.1.4 and pyelftools 0.33.
# Build only a private temporary copy, keeping bare-metal code out of host builds.
set -eu
cd "$(dirname "$0")/.."
src=$PWD
out=$(mktemp -d "${TMPDIR:-/tmp}/fn-dsa-thumb.XXXXXXXX")
echo "Benchmark output in $out"
for crate in fn-dsa-comm fn-dsa-kgen fn-dsa-sign; do
    mkdir "$out/$crate"
    cp -R "../$crate/src" "../$crate/Cargo.toml" "$out/$crate/"
done
cp Cargo.lock "$out/fn-dsa-sign/"
cp -R tools "$out/fn-dsa-sign/"
cd "$out/fn-dsa-sign"
cat >>Cargo.toml <<'TOML'

[[bin]]
name = "thumb"
path = "tools/thumb.rs"
required-features = ["experimental_fixed"]
test = false
TOML
FN_DSA_ARM_FIXTURES="$out" FN_DSA_FIXED_VECTORS="$out/host.vectors" \
    cargo +1.99.1 test --locked --release --lib --features experimental_fixed signature_vectors
for target in thumbv7m-none-eabi thumbv7em-none-eabi; do
    cargo +nightly-2026-06-03 rustc -Zbuild-std=core,alloc --locked --release \
        --bin thumb --target "$target" --features experimental_fixed,div_emu,sqrt_emu \
        -- -C link-arg=-Ttext=0x10000 -C link-arg=-e -C link-arg=bench
    cp "target/$target/release/thumb" "$out/run-$target.elf"
done
headers=$(python3 -c 'from pathlib import Path; import unicorn; print(Path(unicorn.__file__).parent / "include")')
case "$(uname -s)" in
    Darwin) cc -I"$headers" -O3 -dynamiclib tools/thumb_count.c -o "$out/counter.dylib" ;;
    *) cc -I"$headers" -O3 -shared -fPIC tools/thumb_count.c -o "$out/counter.dylib" ;;
esac
python3 tools/thumb.py "$out" run
test "$(wc -l < "$out/run.vectors")" -eq 4
while IFS= read -r row; do
    grep -Fxq "$row" "$out/host.vectors"
done < "$out/run.vectors"
python3 "$src/../../opensk/tools/check_fndsa.py" vectors < "$out/run.vectors"
