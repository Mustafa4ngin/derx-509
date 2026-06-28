#!/bin/bash
set -e
for f in der_fuzzer pem_fuzzer x509_fuzzer; do $CC $CFLAGS -Iinclude -Isrc fuzz/$f.c src/*.c $LIB_FUZZING_ENGINE -o $OUT/$f ; done
echo "Build complete"
