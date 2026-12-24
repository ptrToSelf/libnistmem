# libnistmem (`libnistmem.so`)

Linux x86_64 Rust shared library (`cdylib` + `rlib`) for guarded heap allocation, PLT/GOT and C-sink interposition (`LD_PRELOAD` or runtime `dlopen()`), post-`dlopen` runtime wrappers, hardware fault handling, and `seccomp-bpf` W^X enforcement.

## What It Does

- **Guarded arena (`src/allocator.rs`)**: Reserves a `2 GiB` `MAP_NORESERVE` arena (`512 MiB` fallback) with `O(1)` page-to-slot lookup (`ARENA_PAGE_TO_SLOT`) and `PROT_NONE` guard pages. Catches spatial overflows/underflows (`CWE-122`/`124`/`125`/`127`/`787`), quarantined UAF (`CWE-416`), double-frees (`CWE-415`), invalid/interior frees (`CWE-590`/`761`), C++ `new`/`delete` and sized-delete mismatches (`CWE-762`), overflow math (`CWE-190`/`680`/`789`), DSE-proof zeroing (`CWE-14` `nistmem_secure_zero`), and exit leaks (`CWE-401`).
- **Vault and GOT hardening (`src/vault.rs`, `src/got_hook.rs`)**: Seals a 256-bit `getrandom` key, resolved `libc.so.6` pointers, MAC-checked callbacks, and the Shadow GOT Ledger inside a `PROT_READ` + `MADV_DONTDUMP` `VaultPage`. Links with Full RELRO (`-z relro -z now`), NX stack, `-Bsymbolic-functions`, `nistmem.map`, and `--remap-path-prefix`. Checks `caller_rip` against registered RX ELF segments, blocks arena `caller_rsp` pivots, validates `DT_STRSZ` and relocation/symbol bounds, restores Full-RELRO pages fail-closed, optionally seals Partial-RELRO `.got.plt` pages (`NISTMEM_LOCK_GOT=1`), and verifies ledger canary + slot MACs in `nistmem_verify_got()`.
- **C sink hooks (`src/got_hook.rs`)**: Intercepts `strcpy`, `strcat`, `strncpy`, `gets` (`CWE-242`), `memcpy`, `memmove`, `memset`, `fgets`, `sprintf`, `snprintf`, and `__*_chk` variants through x86_64 SysV `global_asm!` stubs. Checks source/destination bounds (`CWE-121`/`122`/`125`/`170`) and rejects `%n` including C23 `%wN`/`%wfN` modifiers (`CWE-134`).
- **Post-`dlopen` wrappers (`src/wrappers.rs`, `include/nistmem.h`)**:
  - `SafeValue<T>` (`nistmem_val_*`): Slab-backed bounded `i64` and `<= 64`-byte values with keystream XOR, SipHash-2-4 MAC, and generation-checked handles.
  - `SafeTextbox` (`nistmem_textbox_*`): Slab, heap, or in-place (`wrap_inplace`) buffers integrated with hooked `strcpy`/`snprintf`/`fgets`, with UTF-8 boundary truncation, ANSI CSI/control stripping, post-sanitize and cross-append `%n` rejection, tail canaries, and `CWE-14` wiping.
  - `SafeFunc<Sig>` (`nistmem_func_*`): RX/non-gadget/prologue-hash CFI and x86_64 SysV assembly fault isolation (`nistmem_arch_try_call`).
- **Self-hardening and seccomp (`src/config.rs`, `src/seccomp_guard.rs`, `src/signal_guard.rs`)**: `AT_SECURE` lockdown, default-off `/usr/bin/llvm-objdump`, `O_NOFOLLOW | O_NONBLOCK` `0600` regular-file log checks with byte cap and ANSI scrubbing (`CWE-117`), `pthread_key_create` slot reclamation (`> 256` threads), one-way `nistmem_lockdown()`, and `seccomp-bpf` (`SECCOMP_FILTER_FLAG_TSYNC` when available) trapping `PROT_WRITE | PROT_EXEC` and x32/non-x86_64 syscalls (`CWE-284`).

## Architecture & Trust Boundaries

```mermaid
flowchart TB
    subgraph Untrusted["Untrusted Caller / Target Process"]
        APP["App Code & C/C++ Calls"]
        EXT["Env Vars / Log Path / ELF Metadata"]
    end

    subgraph Ingress["Boundary Checks"]
        CFG["config.rs (AT_SECURE, O_NOFOLLOW log, target filter)"]
        GOT["got_hook.rs (caller_rip RX / caller_rsp pivot / C sinks)"]
        SEC["seccomp_guard.rs (W^X & x32/ia32 BPF + TSYNC)"]
        ENV["env_guard.rs (seqlock RX map, pipe probe, /proc/self/maps)"]
    end

    subgraph Runtime["Protected Runtime Core"]
        ALLOC["allocator.rs (MAP_NORESERVE arena, guard pages, quarantine)"]
        WRAP["wrappers.rs (SafeValue, SafeTextbox, SafeFunc)"]
        SIG["signal_guard.rs + disasm.rs (async-signal-safe, iced-x86)"]
        REP["report.rs (stack buffer, ANSI scrub, byte cap)"]
        THR["thread_state.rs (altstack, TCB slot, pthread dtor)"]
    end

    subgraph Sealed["Sealed TCB (PROT_READ + MADV_DONTDUMP)"]
        VLT["vault.rs (256-bit key, libc ptrs, Shadow GOT Ledger, canary)"]
    end

    EXT --> CFG
    EXT --> ENV
    APP --> GOT
    APP --> WRAP
    APP --> SEC
    GOT --> ENV
    GOT --> ALLOC
    GOT --> WRAP
    GOT --> VLT
    WRAP --> ALLOC
    WRAP --> VLT
    WRAP --> THR
    ALLOC --> SIG
    SEC -->|SIGSYS| SIG
    VLT -->|SIGSEGV on write| SIG
    SIG --> ENV
    SIG --> REP
    SIG --> THR
    SIG --> VLT
```

## Fault-Handling Flow

```mermaid
flowchart TD
    FAULT["Hardware Fault / SIGSYS / Software Trap"]
    VAULT{"fault_addr inside VaultPage?"}
    ISO{"Active SafeFunc frame and not locked down?"}
    MODE{"Configured NISTMEM_MODE"}
    SKIP_LIM{"fault_num <= max_faults?"}
    DRY_LIM{"fault_num <= max_faults?"}
    SKIPPABLE{"Normal non-control-flow insn?"}
    DRYMAP{"SIGSEGV/SIGBUS on arena guard page?"}

    STOP["SAFE-STOP: auth callback, optional SIGSTOP, _exit"]
    UNWIND["Unwind SafeCallFrame (action_taken=3, return -4)"]
    SKIP["SKIP: zero dst regs, advance RIP (SIGSYS: -EPERM)"]
    DRY["DRY-RUN: temp RW, arm EFLAGS.TF, SIGTRAP restores PROT_NONE"]

    FAULT --> VAULT
    VAULT -->|Yes| STOP
    VAULT -->|No| ISO
    ISO -->|Yes| UNWIND
    ISO -->|No| MODE
    MODE -->|safe-stop| STOP
    MODE -->|skip| SKIP_LIM
    MODE -->|dry-run| DRY_LIM
    SKIP_LIM -->|No| STOP
    SKIP_LIM -->|Yes| SKIPPABLE
    DRY_LIM -->|No| STOP
    DRY_LIM -->|Yes| DRYMAP
    SKIPPABLE -->|Yes| SKIP
    SKIPPABLE -->|No| STOP
    DRYMAP -->|Yes| DRY
    DRYMAP -->|No| SKIPPABLE
```

## Build & Test

```bash
cargo build --offline --release
cargo clippy --offline --all-targets -- -D warnings
cargo test --offline
./scripts/run_matrix.sh
```

## Wrapper Latency Benchmark

Measured by `./scripts/run_matrix.sh` (`100000` ops per wrapper, median `ns/op`, gate `< 50 ns/op`):

```mermaid
xychart-beta
    title "Wrapper Median Latency (-O2 dlopen, run_matrix.sh)"
    x-axis ["SafeValue", "SafeTextbox", "SafeFunc", "Gate (50 ns)"]
    y-axis "ns/op (lower is better)" 0 --> 55
    bar [27.90, 29.08, 36.64, 50.00]
```

| Opt | Inject | `SafeValue` (ns/op) | `SafeTextbox` (ns/op) | `SafeFunc` (ns/op) |
| :--- | :--- | ---: | ---: | ---: |
| `-O0` | `dlopen` | 27.68 | 29.48 | 39.75 |
| `-O0` | `preload` | 27.67 | 29.28 | 39.62 |
| `-O1` | `dlopen` | 27.96 | 29.07 | 36.64 |
| `-O1` | `preload` | 27.96 | 29.07 | 36.64 |
| `-O2` | `dlopen` | 27.90 | 29.08 | 36.64 |
| `-O2` | `preload` | 27.94 | 29.07 | 36.64 |
| `-O3` | `dlopen` | 27.93 | 29.08 | 45.21 |
| `-O3` | `preload` | 27.89 | 29.08 | 44.77 |

Matrix result: `271 / 271` checks passed across `-O0..-O3` (`dlopen` and `LD_PRELOAD`), plus `7 / 7` Rust unit tests.

## Environment Variables (`NISTMEM_*`)

| Variable | Default | Behavior |
| :--- | :--- | :--- |
| `NISTMEM_MODE` | `safe-stop` | `safe-stop`, `skip` (`jmp`: RIP advance + reg zero), or `dry-run` (`audit`: `EFLAGS.TF` single-step) |
| `NISTMEM_SECCOMP` | `off` (`wx` if `AT_SECURE`) | `1`/`wx` traps `PROT_WRITE \| PROT_EXEC` and non-x86_64/x32 ABI; `2`/`strict` also traps `execve`/`execveat`/`ptrace` |
| `NISTMEM_TARGET_EXE` | *(all)* | Under `LD_PRELOAD`, enable hooks only when `/proc/self/exe` matches basename or absolute path |
| `NISTMEM_MAX_FAULTS` | `32` | Fault limit for `skip` / `dry-run` (clamped `1..100000`) |
| `NISTMEM_FREEZE_ON_STOP` | `0` | Raise `SIGSTOP` before `_exit` in `safe-stop` (off under `AT_SECURE` / `lockdown`) |
| `NISTMEM_EXIT_CODE` | `139` | Exit status for `safe-stop` (`0` maps back to `139`) |
| `NISTMEM_PATCH_GOT` | `1` | Patch target PLT/GOT entries on startup |
| `NISTMEM_LOCK_GOT` | `0` | Eagerly resolve and `mprotect(PROT_READ)` Partial-RELRO GOT pages after patching |
| `NISTMEM_VERIFY_CALLER` | `1` | Check `caller_rip` is in a registered RX segment and `caller_rsp` is outside the arena |
| `NISTMEM_BLOCK_FMT_N` | `1` | Reject `%n` (including C23 `%wN`/`%wfN`) in hooked `sprintf` / `snprintf` (`CWE-134`) |
| `NISTMEM_GUARD_ALLOCS` | `1` | Route heap allocations through the guarded `MAP_NORESERVE` arena |
| `NISTMEM_QUARANTINE_SIZE` | `256` | Freed-slot quarantine cap before reuse (clamped `1..2048`) |
| `NISTMEM_MAX_ALLOC_BYTES` | `1 GiB` | Per-allocation size cap (clamped `4096..16 GiB`) |
| `NISTMEM_EXACT_TAIL` | `0` | Byte-align allocations flush against the trailing `PROT_NONE` guard page |
| `NISTMEM_ALIGN_LEFT` | `0` | Left-align allocations flush against the leading `PROT_NONE` guard page (`CWE-124`/`127`) |
| `NISTMEM_REPORT_LEAKS_AT_EXIT` | `1` | Report unfreed allocations on process exit (`CWE-401`) |
| `NISTMEM_LOG_PATH` | *(stderr)* | Validated regular-file log path (`O_NOFOLLOW \| O_NONBLOCK`, `0600`, `nlink == 1`, owned by `euid`) |
| `NISTMEM_REPORT_FD` | `2` | Writable fd used when `NISTMEM_LOG_PATH` is unset |
| `NISTMEM_MAX_LOG_BYTES` | `16 MiB` | Per-process log byte cap (min `4096`) |
| `NISTMEM_OBJDUMP` | `0` | Opt-in `/usr/bin/llvm-objdump` crash annotation (off under `AT_SECURE`, `lockdown`, or `strict` seccomp) |
| `NISTMEM_NO_DUMP` | `0` | Call `prctl(PR_SET_DUMPABLE, 0)` on startup |
| `NISTMEM_VERBOSE` | `0` | Emit startup/diagnostic lines |

**[!!!] Note: NISTMEM_NO_DUMP is not a security boundary by itself.
  A user who can modify the process environment or intercept the setting may 
  enable or disable it by supplying env var and hooking; additional safeguards are required.**

**Made with LLM assistance?** Yes.

