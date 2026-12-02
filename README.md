# binbun

<img align="right" width="18%" src="gui/app/assets/logo/binbun-icon.svg" alt="binbun logo">

[![license](https://img.shields.io/badge/license-MIT%20or%20Apache--2.0-blue?style=flat-square&labelColor=1c1c1c)](#license)
[![CI](https://img.shields.io/github/actions/workflow/status/dmaivel/binbun/ci.yml?style=flat-square&labelColor=1c1c1c&logo=githubactions&logoColor=white&label=CI)](https://github.com/dmaivel/binbun/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/binbun?style=flat-square&labelColor=1c1c1c&logo=python&logoColor=white)](https://pypi.org/project/binbun/)
[![crates.io](https://img.shields.io/crates/v/binbun?style=flat-square&labelColor=1c1c1c&logo=rust&logoColor=white)](https://crates.io/crates/binbun)

A collaborative reverse engineering framework with an interactive decompiler for x86 and AArch64, built as reusable libraries for Rust, Python, C and C++.

- Disassemble x86 and AArch64 from ELF, PE and Mach-O; [decompile](https://binbun.org/docs/decompiler/) x86-64 and AArch64 to C.
- Trace each line of C to its instructions; `why` shows the evidence for a type or name.
- Run [`verify`](https://binbun.org/docs/verify/) to see where a function's decompiled form and its machine code disagree.
- [Share](https://binbun.org/docs/collaboration/) an end-to-end encrypted project, discuss code at an address and undo your own edits.
- Bring your own [agent](https://binbun.org/docs/agents/): in your window or headlessly, through [Python](https://binbun.org/docs/python/) or over MCP.

**[Download](https://binbun.org/download)** · [Docs](https://binbun.org/docs/) · [Python API](https://binbun.org/docs/reference/python/) · [Discussions](https://github.com/dmaivel/binbun/discussions)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="site/static/assets/preview/one-dark.webp">
  <img src="site/static/assets/preview/one-light.webp" width="100%" alt="A shared binbun session on bash's get_directory_stack, seen by its host ana: the function list, the disassembly and the decompiled C, where collaborators kit and sam each have a cursor on a line in their own colour and kit has renamed v6 to words; in the title bar, kit's and sam's avatars; on the right, the session's chat, where the three discuss the function">
</picture>

> [!WARNING]
> binbun is in preview. Expect breaking changes to its APIs, project files and output.

## Install

Download the app for macOS, Windows or Linux from [binbun.org](https://binbun.org/download), or on Linux and macOS:

```sh
curl -fsSL https://binbun.org/install.sh | sh
```

As libraries:

```sh
pip install binbun          # Python: the whole engine
cargo add binbun            # Rust: the engine
cargo add binbun-session    # Rust: the engine with background analysis, projects and undoable edits
cargo add binbun-disasm     # Rust: the disassemblers, x86 and AArch64
```

For C and C++, `libbinbun` (the decoders, so far) and its headers are in every [release](https://github.com/dmaivel/binbun/releases).

## Quickstart: the command line

The `binbun` executable opens the app with no arguments and runs a command with one. Each command takes the binary first and prints to standard output. On Linux, with bash as the example (its addresses differ between builds):

```sh
binbun functions /usr/bin/bash                  # every function: entry, blocks, name
binbun decompile /usr/bin/bash main             # one function's C; several names, or none for all
binbun decompile /usr/bin/bash > bash.c
binbun cfg /usr/bin/bash main                   # its blocks and instructions
binbun xrefs /usr/bin/bash main                 # what refers to it
binbun strings /usr/bin/bash --referenced
```

C is in the reading view by default, as in the app: it assumes the checks the processor makes on the way, such as a canonical address or an aligned stack, and its first line counts those assumptions (`binbun --help` lists them). `--view exact` keeps each check in the code. `--debug FILE` reads a separate debug file; a PE image finds its PDB itself.

Two commands tell you how far to trust the C:

```sh
binbun why /usr/bin/bash main                   # where each name and type comes from
binbun verify /usr/bin/bash main                # the exact C run against the machine code on sampled states
```

The same from Python:

```python
import binbun

with binbun.open("/usr/bin/bash") as db:        # view="exact" for exact C
    main = db.functions.get_by_name("main")
    print(main.decompile().text)
    print(main.verify().verdict)                # agreed, differs or not_checkable
    for item in main.why().items:
        print(item)
```

### Projects

A project holds your edits to one binary: names, comments, types, threads. binbun keys it by the binary's contents and keeps it under `projects/` in its data folder (`binbun paths data`). The app, the commands and Python share it.

```sh
binbun edit /usr/bin/bash rename main bash_main
binbun edit /usr/bin/bash comment 0x1c6c0 'parses the options, then runs the shell'   # main's entry, from `functions`
binbun edit /usr/bin/bash state                 # changes 2, chains 1, conflicts 0, refused 0
```

`decompile` reads the binary alone. `why` and `verify` read a project when given its folder with `--project DIR`. Python opens the binary's project unless given `project=False`:

```python
with binbun.open("/usr/bin/bash") as db:         # the project the app opens
    main = db.functions.get_by_name("bash_main")
    with db.transaction("Name main"):            # one undo step
        db.functions.set_name(main, "shell_main")
    print(main.decompile().text)                 # void shell_main(int32_t a1, ...)
```

`binbun share FILE` puts a project online and prints a ticket; `binbun join TICKET` joins it ([Collaboration](https://binbun.org/docs/collaboration/)). Every command is in [The command line](https://binbun.org/docs/command-line/).

## Agents

binbun lets you bring your own harness: it includes no model and needs no AI account. An agent can:

- **work in your window** (`binbun.connect(agent="Codex")`) as a participant with its own avatar and cursor, each of its edits its own undo step;
- **propose rather than edit:** a suggestion with its rationale and evidence, for someone to accept or dismiss, or a thread at the address it is about;
- **check its claims:** `verify` tests a function's C against its machine code, and `why` says why each variable has its type and name;
- **work headless** with the Python package, the same API as your scripts;
- **use binbun as tools** through `binbun mcp`, if its harness only calls tools.

Setup for each harness is in [Agents](https://binbun.org/docs/agents/), or in the app under **File › Connect an Agent…**.

## How it works

A function goes from machine code to C through three intermediate representations:

| Step | What it gives | Crates |
|---|---|---|
| Decode | Instructions | `binbun-x86`, `binbun-aarch64` |
| Lift each instruction | **L0**: its effect on registers, flags and memory, from hand-written semantics checked against the processor (and, for AArch64, Arm's specification) | `binbun-x86-lift`, `binbun-aarch64-lift` |
| Build the function | **L1**: SSA over every register, flag and memory | `binbun-ssa` |
| Lower, simplify, structure and type | **L2**: statements over typed variables | `binbun-decompile`, `binbun-typeinfer` |
| Print | C, over `binbun_defs.h` | `binbun-print` |

Each L2 statement keeps the instructions and L1 values it came from, so every line of C leads back to its instructions. `verify` runs a function's L1 and the L2 its C prints on the same sampled states and compares what they do.

`binbun stages FILE FUNCTION` lists the steps one function goes through; `--stage NAME` prints one, and `--diff` with it marks what changed from the step before. Here is `square`, compiled with `gcc -O2` (GCC 16, x86-64):

```c
int square(int x) { return x * x; }
```

```text
0x1130  imul edi, edi
0x1133  mov eax, edi
0x1135  ret
```

Lifting gives 37 lines of L1. The entry block takes every register and flag as a value (`v7` is `rdi`, `v4` is `rsp`). `imul` multiplies the sign-extended halves at 64 bits, keeps the low 32 and sets the carry and overflow flags from whether the product fit. The flags the manual leaves undefined become `undefined` sites, which a processor profile (`--profile`) can answer. `ret` checks that the stack pointer and the return address are canonical before it returns.

<details>
<summary>L1 after lifting (the instructions' block)</summary>

```text
b1 @0x1130 ():
  0x1130  v84:32 = extract v7, 0, 32
  0x1130  v85:32 = extract v7, 0, 32
  0x1130  v86:64 = sext v84
  0x1130  v87:64 = sext v85
  0x1130  v88:64 = mul v86, v87
  0x1130  v89:32 = extract v88, 0, 32
  0x1130  v90:64 = sext v89
  0x1130  v91:1 = ne v90, v88
  0x1130  v92:64 = zext v89
  0x1130  v93:1 = undefined @imul2.sf(v84, v85, v21, v89, v91)
  0x1130  v94:1 = undefined @imul2.zf(v84, v85, v20, v89, v91)
  0x1130  v95:1 = undefined @imul2.af(v84, v85, v19, v89, v91)
  0x1130  v96:1 = undefined @imul2.pf(v84, v85, v18, v89, v91)
  0x1133  v97:32 = extract v92, 0, 32
  0x1133  v98:64 = zext v97
  0x1135  v99:48 = extract v4, 0, 48
  0x1135  v100:64 = sext v99
  0x1135  v101:1 = ne v100, v4
  branch v101, b2(), b3()
```

</details>

Lowering turns the L1 into L2 statements over variables, each annotated with what it came from (`%v86` an L1 value, `@0x1130` an instruction, `^b1` a block). The passes after it rewrite those statements:

| After | `square`'s statements |
|---|---|
| `lowering` | `v1 = sext.64(v0)`, `v2 = zext.64(extract(mul(v1, v1), 0, 32))`, `return extract(v2, 0, 32)`, between gotos and labels |
| `structure` | the same three, without the gotos |
| `propagate`, `dead-code` | `v1 = sext.64(v0)`, `return extract(zext.64(extract(mul(v1, v1), 0, 32)), 0, 32)` |
| `narrow` | `v4 = extract(sext.64(v0), 0, 32)`, `return extract(zext.64(extract(mul(sext.64(v4), sext.64(v4)), 0, 32)), 0, 32)` |
| `rules` | `v4 = v0`, `return mul(v4, v4)`: the low 32 bits of a product of sign-extended values are the 32-bit product |
| `propagate`, `dead-code` | `return mul(v0, v0)` |
| `c` | `return a1 * a1;` |

```c
int32_t square(int32_t a1)
{
    return a1 * a1;
}
```

A loop takes more passes. Here is `sum` from the same file, in the reading view:

```c
int sum(const int *values, int n) {
    int total = 0;
    for (int i = 0; i < n; i++)
        total += values[i];
    return total;
}
```

`structure` finds a `do … while` that walks a pointer, `array-loops` turns the pointer into an index, and `loops` makes the loop a `for`:

<details>
<summary>L2 after <code>structure</code>, <code>array-loops</code> and <code>loops</code> (statements only, their provenance left out)</summary>

```text
structure:
  s5: if or(ne(extract(v2, 31, 1), 0x0:1), eq(v2, 0x0:32)) {
    s43: return 0x0:32
  }
  s7: v3 = add(add(0x0:64, v0), mul(zext.64(v1), 0x4:64))
  s8: v6 = 0x0:64
  s44: do {
    s11: v4 = extract(v6, 0, 32)
    s12: v5 = add(0x0:64, v0)
    s25: v6 = zext.64(add(v4, mem<bits32>(v5)))
    s26: v0 = add(v0, 0x4:64)
  } while ne(v0, v3)
  s39: return extract(v6, 0, 32)

array-loops:
  s5: if sle(v1, 0x0:32) {
    s43: return 0x0:32
  }
  s7: v3 = add(v0, mul(zext.64(v1), 0x4:64))
  s8: v8 = 0x0:32
  s45: v9 = 0x0:64
  s44: do {
    s25: v8 = add(v8, mem<bits32>(add(v0, mul(v9, 0x4:64))))
    s26: v9 = add(v9, 0x1:64)
  } while ne(v9, zext.64(v1))
  s39: return v8

loops:
  s5: if sle(v1, 0x0:32) {
    s43: return 0x0:32
  }
  s8: v8 = 0x0:32
  s44: for (s45: v9 = 0x0:64; ult(v9, zext.64(v1)); s26: v9 = add(v9, 0x1:64)) {
    s25: v8 = add(v8, mem<bits32>(add(v0, mul(v9, 0x4:64))))
  }
  s39: return v8
```

</details>

```c
int32_t sum(int32_t *a1, int32_t a2)
{
    if (a2 <= 0)
        return 0;

    int32_t result = 0;
    for (uint64_t i = 0; i < (uint64_t)a2; i++)
        result += a1[i];

    return result;
}
```

In exact C, the loop also tests that each address it loads from is canonical, since the load would fault otherwise; the reading view assumes it and says so in a comment above the function.

## Benchmarks

<details>
<summary>Decompilation against Ghidra and angr</summary>
<br>

DecompileBench's compile test on stripped Debian bash and glibc's libc, each tool given a copy it cannot find the debug file for: the share of functions whose C compiles unmodified with the tool's own declarations, the share whose parameter count matches the debug information, and the wall-clock time to decompile the whole file, startup included. Details, the other prototype and structure scores, and where binbun loses: [bench/results/decompile.md](bench/results/decompile.md).

![Decompilation: compiles as written, parameter count right, whole-file time](media/bench-decompile-overview.svg)

</details>

<details>
<summary>AArch64 decoding</summary>
<br>

A linear sweep of Debian arm64 libc, libstdc++, libcrypto and bash. Details: [bench/results/README.md](bench/results/README.md).

![AArch64 decoder throughput](media/bench-throughput-aarch64.svg)

</details>

<details>
<summary>x86-64 decoding</summary>
<br>

A linear sweep of libc and libcrypto. binbun's decoder gives XED's full answer (instruction form, implicit operands, XED's error rules), more than the others compute. Details: [bench/results/README.md](bench/results/README.md).

![x86-64 decoder throughput](media/bench-throughput-x86.svg)

</details>

## Documentation

- [Getting started](https://binbun.org/docs/getting-started/)
- [Switching from other tools](https://binbun.org/docs/switching/)
- [The decompiler](https://binbun.org/docs/decompiler/) and [verify](https://binbun.org/docs/verify/)
- [Collaboration](https://binbun.org/docs/collaboration/)
- [Python and agents](https://binbun.org/docs/python/)
- [The command line](https://binbun.org/docs/command-line/)

## Building from source

binbun builds with the Rust toolchain pinned in `rust-toolchain.toml`. The app is built on [GPUI](https://www.gpui.rs) and needs its platform libraries on Linux:

```sh
# Debian, Ubuntu
sudo apt install build-essential pkg-config libfontconfig-dev libxcb1-dev libxkbcommon-dev libxkbcommon-x11-dev
# Fedora
sudo dnf install gcc pkgconf-pkg-config fontconfig-devel libxcb-devel libxkbcommon-devel libxkbcommon-x11-devel
# Arch
sudo pacman -S base-devel fontconfig libxcb libxkbcommon libxkbcommon-x11
```

```sh
git clone https://github.com/dmaivel/binbun && cd binbun
(cd gui && cargo build --release)    # the app and every command: gui/target/release/binbun
cargo build --release -p binbun-cli  # the commands without the app: target/release/binbun
maturin build --release              # the Python package: target/wheels
```

The app's build downloads the pinned source of libghostty-vt, its terminal emulator (on macOS, its prebuilt library), and the Zig it builds with (`scripts/zig.sh`, into `gui/target/zig`, the first time), each checked against its SHA-256; set `GHOSTTY_SOURCE_DIR` to build from a copy you have. On Windows, set `ZIG` first: `export ZIG=$(scripts/zig.sh)` in Git Bash. Its notices are in [gui/LIBGHOSTTY](gui/LIBGHOSTTY).

How to test a change, the oracles and the benchmarks are in [docs/](docs/). To contribute, see [CONTRIBUTING.md](CONTRIBUTING.md); to report a security problem privately, [SECURITY.md](SECURITY.md).

## License

MIT or Apache-2.0, at your option ([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)). `third_party/xed` and the files generated from it are Apache-2.0; `third_party/aarchmrs` and the files generated from it are BSD-3-Clause (Arm).
