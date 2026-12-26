#!/bin/sh
# Builds smb-ffi and generates the Python and C++ bindings into target/ffi.
#
# UNIFFI_BINDGEN_CPP: path to uniffi-bindgen-cpp for uniffi 0.32.2. It has no
# release tag yet, so install the pinned commit:
#   cargo install uniffi-bindgen-cpp --locked --rev e264298cda70 \
#     --git https://github.com/NordSecurity/uniffi-bindgen-cpp
set -eu
cd "$(dirname "$0")/../.."

cpp_bindgen="${UNIFFI_BINDGEN_CPP:-uniffi-bindgen-cpp}"
case "$(uname -s)" in
Darwin) library=libsmb_ffi.dylib ;;
*) library=libsmb_ffi.so ;;
esac

# Python: with asyncio. The bindgen is a debug build, so that its `cli` feature
# does not end up in the library.
cargo build --release -p smb-ffi --lib --features asyncio
cargo run -p smb-ffi --features cli --bin uniffi-bindgen -- generate \
    --library "target/release/$library" --language python --no-format --out-dir target/ffi/python
cp "target/release/$library" target/ffi/python/

# C++: without asyncio, which uniffi-bindgen-cpp does not support.
cargo build --release -p smb-ffi --lib
"$cpp_bindgen" --library "target/release/$library" --out-dir target/ffi/cpp
cmake -S bindings/smb-ffi/cpp -B target/ffi/cpp-build -DCMAKE_BUILD_TYPE=Release \
    -DSMB_FFI_GENERATED="$PWD/target/ffi/cpp" -DSMB_FFI_LIBRARY="$PWD/target/release/$library"
cmake --build target/ffi/cpp-build
