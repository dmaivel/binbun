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
  <source media="(prefers-color-scheme: dark)" srcset="site/static/assets/preview/dark.webp">
  <img src="site/static/assets/preview/light.webp" width="100%" alt="binbun on glBLAS's sgemm4x4 demo: the function list, main's disassembly beside its decompiled C (each call's arguments labelled with their parameters' names, a loop folded), and below them the cross-references to glblasMalloc beside a Claude Code terminal; on the right, a finding Claude Code filed on glblasMalloc, that is_padded is computed in float and is wrong for sizes from 2^24 bytes, with the lines of C it cites as evidence">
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

## Quickstart: CLI

The `binbun` executable opens the app with no arguments and runs a command with one:

```sh
binbun functions /usr/bin/bash                  # every function: entry, blocks, name
binbun decompile /usr/bin/bash main             # one function's C; several names, or none for all
binbun decompile /usr/bin/bash > bash.c
binbun cfg /usr/bin/bash main                   # its blocks and instructions
binbun xrefs /usr/bin/bash main                 # what refers to it
binbun strings /usr/bin/bash --referenced
```

C is decompiled under every assumption by default, as in the app: it assumes the checks the processor makes on the way pass, such as a canonical address or an aligned stack. `--assume none` keeps each check in the code; `--no-assume NAME` switches one off (`binbun --help` lists them). `--debug FILE` reads a separate debug file; a PE image finds its PDB itself.

Two commands tell you how far to trust the C:

```sh
binbun why /usr/bin/bash main                   # where each name and type comes from
binbun verify /usr/bin/bash main                # the C run against the machine code on sampled states
```

The same from Python:

```python
import binbun

with binbun.open("/usr/bin/bash") as db:        # assume="none" for the C under no assumption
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

Each line of C keeps the instructions it came from, so you can always trace it back. `verify` runs a function's L1 and its final L2 on the same sampled states and compares what they do.

### Example: `square`

```c
int square(int x) { return x * x; }
```

**1. Machine code.** On x86-64, `gcc -O2` compiles it to three instructions:

```text
0x1130  imul edi, edi
0x1133  mov eax, edi
0x1135  ret
```

**2. L0: each instruction on its own.** The lifter spells out what each instruction does, reading and writing registers by name. `imul` reads the low 32 bits of `rdi` twice (`l0`, `l1`), sign-extends both to 64 bits, multiplies them and keeps the low 32 bits (`e5`), then writes `rdi` and the flags; `mov` copies `edi` into `rax`, zero-extended; `ret` checks that `rsp` and the return address it loads are canonical, then returns:

```text
0x1130  imul edi, edi
  (semantics
    (locals 32 32 1 1 1 1 1)
    (exprs
      (e0 32 (local l0))
      (e1 32 (local l1))
      (e2 64 (sext e0))
      (e3 64 (sext e1))
      (e4 64 (mul e2 e3))
      (e5 32 (extract e4 0 32))
      ...
      (e9 64 (zext e5))
      ...)
    (body
        (read l0 rdi 0 32)
        (read l1 rdi 0 32)
        ...
        (write rdi 0 64 e9)
        ...))
0x1133  mov eax, edi
  (semantics
    (locals 32)
    (exprs
      (e0 32 (local l0))
      (e1 64 (zext e0)))
    (body
        (read l0 rdi 0 32)
        (write rax 0 64 e1)))
0x1135  ret
  (semantics
    (locals 64 64)
    (exprs
      ...)
    (body
        (read l0 rsp 0 64)
        (if e3 (then
          (trap stack)) (else))
        (load l1 e0 8)
        (write rsp 0 64 e6)
        (if e9 (then
          (trap protection)) (else))
        (return e4)))
```

**3. L1: the whole function.** Lifting joins the instructions into one function in SSA form: reading a register gives the value it holds (`v7` is `rdi` at entry), so `imul`'s `e0` to `e5` become `v84` to `v89`. The flags and the checks `ret` makes come along: 37 lines in all.

```text
0x1130  v84:32 = extract v7, 0, 32
0x1130  v85:32 = extract v7, 0, 32
0x1130  v86:64 = sext v84
0x1130  v87:64 = sext v85
0x1130  v88:64 = mul v86, v87
0x1130  v89:32 = extract v88, 0, 32
```

**4. L2: statements over variables.** Lowering keeps only what the result depends on (the flags go) and turns values into variables; `v0` is the parameter in `rdi`:

```text
v1 = sext.64(v0)
v2 = zext.64(extract(mul(v1, v1), 0, 32))
return extract(v2, 0, 32)
```

**5. Simplified.** Passes substitute the variables and cancel the widening and narrowing: the low 32 bits of a 64-bit product of sign-extended values are the 32-bit product.

```text
return mul(v0, v0)
```

**6. C.** The printer gives it types and names:

```c
int32_t square(int32_t a1)
{
    return a1 * a1;
}
```

To follow any function through every step, run `binbun stages FILE FUNCTION`; `--stage NAME` prints one step, and `--diff` shows what it changed.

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
