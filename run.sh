#!/bin/bash
# End-to-end source-based code coverage for a BPF program.
# Needs: a clang/LLVM build with BPF profile support ($LLVM_BIN), bpftool,
# root (sudo) for loading BPF, and a C compiler for the trigger program.
set -euo pipefail
LLVM_BIN=${LLVM_BIN:?set LLVM_BIN to the bin directory of the LLVM build}
PIN=/sys/fs/bpf/covdemo
cd "$(dirname "$0")"

# 1. Compile with coverage instrumentation. -g is required: the BPF static
#    linker and libbpf need BTF for the counter variables.
"$LLVM_BIN/clang" --target=bpf -O2 -g -fprofile-instr-generate -fcoverage-mapping \
  -c prog.bpf.c -o prog.bpf.o

# 2. Link with the BPF static linker, as a multi-file program would be.
bpftool gen object prog.o prog.bpf.o

# 3. Load and attach with libbpf (through bpftool). libbpf turns
#    .bss.prf_cnts into an array map holding the counters.
sudo rm -rf "$PIN"; sudo mkdir -p "$PIN"
sudo bpftool prog loadall prog.o "$PIN/progs" pinmaps "$PIN/maps" autoattach 2>/dev/null

# 4. Run the program in the kernel: 10 getpid() calls from "covdemo".
gcc -O2 -o covdemo covdemo.c
./covdemo 10

# 5. Read the counters out of the map, and detach.
sudo bpftool -j map dump pinned "$PIN/maps/_bss_prf_cnts" > counters.json
echo "== The program's own counters (prog.bss map)"
sudo bpftool map dump pinned "$PIN/maps/prog_bss"
sudo rm -rf "$PIN"

# 6. Turn them into a profile and show coverage.
python3 bpf_profdata.py prog.o counters.json prog.proftext
"$LLVM_BIN/llvm-profdata" merge -o prog.profdata prog.proftext
echo "== Coverage (llvm-cov show)"
"$LLVM_BIN/llvm-cov" show prog.o -instr-profile=prog.profdata
