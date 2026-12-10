<div align="center">
  <img src="assets/banner.svg" alt="Radon 2: coverage-guided fuzzing in C + x86-64 assembly" width="100%">

  <p>
    <b>A coverage-guided fuzzer written from scratch in C and x86-64 assembly.</b><br>
    It fuzzes programs you can rebuild from source, and binaries you cannot.
  </p>

  <p>
    <a href="https://github.com/MrEx-Right/Radon2/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/MrEx-Right/Radon2/ci.yml?branch=main&style=flat-square&label=CI&labelColor=0d1117" alt="CI"></a>
    <img src="https://img.shields.io/badge/version-2.0.0-4ade80?style=flat-square&labelColor=0d1117" alt="Version 2.0.0">
    <img src="https://img.shields.io/badge/license-GPLv3-22d3ee?style=flat-square&labelColor=0d1117" alt="License GPLv3">
    <img src="https://img.shields.io/badge/C_%2B_x86--64_ASM-no_Go%2C_no_deps-f59e0b?style=flat-square&labelColor=0d1117" alt="C + x86-64 assembly">
    <img src="https://img.shields.io/badge/platform-Linux_x86--64-64748b?style=flat-square&labelColor=0d1117" alt="Linux x86-64">
  </p>

  <p>
    <a href="#-quick-start">Quick start</a> ·
    <a href="#-features">Features</a> ·
    <a href="#-benchmarks-vs-afl">Benchmarks</a> ·
    <a href="#-command-line">Command line</a> ·
    <a href="#-output">Output</a> ·
    <a href="CHANGELOG.md">Changelog</a>
  </p>
</div>

---

## ⚡ Overview

Radon 2 is a ground-up rewrite of Radon. The Go orchestrator is gone: the
whole fuzzer, its compiler toolchain and the runtime it injects into targets
are C and assembly. The command line is `rn2`.

It has **two modes that share one engine**:

| | Source mode | Binary mode |
|---|---|---|
| Target | anything you can rebuild with `rn2-cc` / `rn2-c++` | an uninstrumented x86-64 ELF |
| Coverage | edges + hit counts (AFL-compatible buckets) | basic blocks, via one-shot `int3` traps |
| How it gets in | assembly rewriting at build time | `LD_PRELOAD` (dynamic) or ptrace injection (static) |
| Use it for | maximum speed and precision | closed-source or hard-to-build targets |

## 🔥 Features

**Execution**
- A real fork server that lives **inside the target**: no `execve`, dynamic
  loading or libc start-up per run.
- Persistent mode (`RN2_LOOP`), deferred start (`RN2_INIT`) and shared-memory
  test cases (`RN2_FUZZ_INIT`) for in-process speed.
- Test cases on stdin through a memfd, or through a file with `@@`.
- Per-run timeouts and full signal classification (`SIGSEGV`, `SIGABRT`,
  `SIGFPE`, `SIGILL`, `SIGBUS`, ...), sanitizer exit codes with `-e`.

**Instrumentation (`rn2-cc`)**
- A drop-in `gcc` / `g++` replacement, with clang through `RN2_CC=clang`. All
  flags, multi-file builds, `-c` and `CC=rn2-cc ./configure && make` work.
- `rn2-as` rewrites the compiler's assembly: it instruments only real code
  (never jump tables or data), skips inline asm, keeps the red zone and the
  flags intact, and uses a TLS edge state that is safe with threads and
  shared objects.
- The runtime in the target is **libc-free**: raw syscalls and assembly only.

**Binary mode (`rn2 -B`)**
- Its own x86-64 decoder (legacy, VEX, EVEX, XOP), checked instruction by
  instruction against `objdump` on more than 1.5 million real instructions.
- Basic blocks are recovered from `.eh_frame` and symbols, so stripped
  binaries work. PIE and non-PIE, dynamic and **static** ELFs are supported.
- Each block is trapped once. When a block is first hit, its trap is removed
  in the fork server too, so the overhead disappears as coverage saturates.

**Engine**
- AFL-style queue with calibration, favored-set culling, `fast` / `explore`
  power schedules, trimming, optional deterministic stages (`-D`), havoc
  with size-changing mutations, splicing and dictionaries (`-x`).
- Coverage map kernels in AVX2 assembly, with a scalar fallback chosen at run
  time.
- Every instance binds itself (and its target) to a CPU core that no other
  `rn2` holds; on WSL2 this alone makes persistent targets ~4x faster.
- `-j N` runs N pinned workers under one supervisor; `-M` / `-S` run a
  distributed session over a shared directory.
- A diff-drawn terminal UI, or one status line every 5 s with `-q`.

**Tools**
- `rn2-showmap`: print the coverage map of an input.
- `rn2-tmin`: shrink a crash or an input while keeping its behaviour.
- `rn2-cmin`: reduce a corpus to the smallest set with the same coverage.

## 📊 Benchmarks vs AFL++

Radon 2 against AFL++ 4.09c on one machine (i5-12450H, WSL2). Every lane ran
**at the same time**, pinned to its own physical core with `taskset` (fuzzer
and target on one CPU, SMT siblings left idle), so background load hit both
fuzzers equally. Same seeds, same time budget, default settings on both sides.

### Coverage

Each fuzzer's queue was replayed through an independent `gcc --coverage`
build, so neither fuzzer's own edge count is trusted.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/bench/coverage-dark.svg">
  <img src="assets/bench/coverage.svg" alt="Lines covered over 30 minutes. cJSON: AFL++ 666, rn2 657 of 1,383. libpng: rn2 3,018, AFL++ 3,000 of 19,083." width="100%">
</picture>

| 30 min | lines | branches | exec/s |
|---|---:|---:|---:|
| cJSON · rn2 | 657 (47.5%) | 418 (45.3%) | 2,581 |
| cJSON · AFL++ | **666** (48.2%) | **428** (46.4%) | **4,574** |
| libpng · rn2 | **3,018** (15.8%) | **768** (12.0%) | 3,040 |
| libpng · AFL++ | 3,000 (15.7%) | 760 (11.9%) | **3,935** |

### Finding bugs

[`bench/bugfarm`](bench/bugfarm/bugfarm.c) is a small parser with **20 planted
bugs**: 15 memory errors caught by AddressSanitizer and 5 infinite loops caught
as hangs, from one-byte triggers to four-byte magic values. Both fuzzers built
it with ASan and identical flags, and ran twice each for 30 minutes. Every saved
crash and hang was replayed through a marked build to name the bug it hit.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/bench/bugs-over-time-dark.svg">
  <img src="assets/bench/bugs-over-time.svg" alt="Bugs found over 30 minutes: rn2 run 2 found 15, rn2 run 1 found 14, AFL++ run 2 found 13, AFL++ run 1 found 12." width="100%">
</picture>

<details>
<summary>Every bug, every run, and the time to its first crash or hang</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/bench/bug-matrix-dark.svg">
  <img src="assets/bench/bug-matrix.svg" alt="Matrix of 20 bugs by 4 runs with the time each bug was first found." width="100%">
</picture>
</details>

| | run 1 | run 2 | both runs together |
|---|---:|---:|---:|
| rn2 | **14** | **15** | 15 |
| AFL++ | 12 | 13 | **16** |

**What this shows, and what it does not**

- rn2 found as many bugs as AFL++ and reached about the same coverage, ahead
  on libpng and slightly behind on cJSON.
- AFL++ is faster: 1.3–1.8x more executions per second in these runs.
  Closing that gap is the next goal.
- AFL++ ran without CmpLog or a dictionary. With them it would likely open the
  four bugs behind a four-byte magic value, which neither fuzzer found here.
- One or two runs per fuzzer are samples, not distributions: a difference of
  one bug is within run-to-run noise. The two fuzzers were instrumented by
  different compilers (`rn2-cc` on gcc 13, `afl-clang-fast` on clang 18).

Reproduce: [`bench/hybrid.sh`](bench/hybrid.sh) (coverage),
[`bench/bugfarm/run.sh`](bench/bugfarm/run.sh) (bugs), then
[`bench/plot.py`](bench/plot.py) redraws these charts. Raw results are in
[`bench/results`](bench/results).

## 🚀 Quick start

Requirements: Linux x86-64, `gcc` (or `clang`), `make`, `binutils`.

```bash
git clone https://github.com/MrEx-Right/Radon2.git
cd Radon2
make            # everything lands in ./build
make test       # unit tests + end-to-end scenarios
sudo make install   # optional, PREFIX=/usr/local
```

### Source mode

```bash
rn2-cc -O2 -g target.c -o target          # or: CC=rn2-cc ./configure && make
mkdir seeds && echo hello > seeds/a
rn2 -i seeds -o out -- ./target           # input on stdin
rn2 -i seeds -o out -- ./target -f @@     # input as a file
```

### Binary mode

```bash
rn2 -B -i seeds -o out -- /path/to/program @@
```

### Many cores

```bash
rn2 -j 8 -i seeds -o out -- ./target      # 8 pinned workers, one view
```

### Persistent harness

```c
#include <rn2.h>

RN2_FUZZ_INIT();                        /* test cases through shared memory */

int main(void) {
    expensive_setup();
    RN2_INIT();                         /* fork server starts here */
    while (RN2_LOOP(10000)) {           /* 10000 inputs per process */
        unsigned len = RN2_FUZZ_LEN;
        unsigned char *buf = RN2_FUZZ_BUF;
        parse(buf, len);
    }
}
```

Built with a plain compiler, the same file runs once on stdin, which is handy
for triage.

## 🧰 Command line

```
rn2 -i <seeds> -o <out> [options] -- <target> [args...]

  -i dir    seeds ('-i -' resumes the session in -o)   -o dir   output
  -B        binary mode            -t ms     timeout (default: auto)
  -m MB     memory limit           -e code   exit code that counts as a crash
  -x path   dictionary             -p sched  fast | explore
  -D        deterministic stages   -s seed   RNG seed
  -j N      N workers              -M/-S n   distributed main/secondary
  -V sec    time limit             -E n      execution limit
  -X        stop at first crash    -q        no UI, periodic status lines
  -d        show target output     --version
```

## 📂 Output

```
out/main/              (out/w00, out/w01, ... with -j)
├── queue/             interesting inputs: id_000042,src_000017,op_havoc,+cov
├── crashes/           id_000003,sig_11,src_000042,op_splice
├── hangs/
├── fuzzer_stats       machine-readable status
├── plot_data          time series
└── cmdline
```

Reproduce a crash by feeding the file to the target exactly as `rn2` did, and
minimise it with `rn2-tmin -i crashes/<file> -o min -- ./target`.

## 🧠 Layout

```
src/rt/      runtime injected into targets (libc-free C + asm)
src/cc/      rn2-cc driver and rn2-as assembly rewriter
src/core/    fuzzer: exec, coverage kernels, mutation, engine, sync, UI
src/bin/     binary mode: ELF reader, x86-64 decoder, CFG, ptrace injector
src/tools/   rn2-showmap, rn2-tmin, rn2-cmin
tests/       unit tests, regression targets, end-to-end scenarios
```

## 📜 License

GPLv3. See [LICENSE](LICENSE).
