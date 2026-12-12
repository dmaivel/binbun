"""The debugger's milestone: one agent, end to end, through ``binbun mcp``
as an MCP host speaks to it (skipped without gdbserver, ``objcopy`` or
the CLI, ``BINBUN_CLI``). On a stripped copy of the debuggee fixture,
opened without a window, the agent learns the API from the ``api`` tool,
then in ``python`` cells: launches the program under ASLR with input
bytes and its database, breaks at the function binbun found at
``parse_header``'s address, reads the buffer its first argument points
at (the input), steps out to ``main``'s code, runs to the end (exit 3);
launches it again with ``crash`` and sees the ``SIGSEGV`` at 0x10 with
its frames; files findings citing the stops as text and the C lines; and
releases both targets, leaving no process. Every assertion reads the
tools' text, as the agent does."""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

import binbun
from test_agent import Mcp

ROOT = Path(__file__).resolve().parents[2]
DEBUGGEE = ROOT / "tests" / "fixtures" / "debuggee-x86_64.elf"
INPUT = b"GET / HTTP/1.0\nHost: binbun\n\n"
NEWLINE = b"\n"

pytestmark = pytest.mark.skipif(
    sys.platform != "linux" or shutil.which("gdbserver") is None or shutil.which("objcopy") is None,
    reason="gdbserver and objcopy on Linux only",
)


@pytest.fixture(scope="module")
def symbols() -> dict[str, int]:
    """The unstripped fixture's functions the test knows, by name."""
    with binbun.open(DEBUGGEE, project=False, debug="none") as db:
        found = {}
        for name in ("parse_header", "main"):
            function = db.functions.get_by_name(name)
            assert function is not None, name
            found[name] = function.entry
        return found


@pytest.fixture()
def stripped(tmp_path: Path) -> Path:
    path = tmp_path / "debuggee"
    subprocess.run(["objcopy", "--strip-all", str(DEBUGGEE), str(path)], check=True)
    path.chmod(0o755)
    assert b"parse_header" not in path.read_bytes()
    return path


@pytest.fixture()
def mcp(stripped: Path) -> Iterator[Mcp]:
    server = Mcp(str(stripped))
    yield server
    server.close()


def text(result: dict[str, Any]) -> str:
    """A tool's answer as the agent reads it; it must not be an error."""
    shown = result["content"][0]["text"]
    assert not result.get("isError"), shown
    return shown


def run(mcp: Mcp, code: str, intent: str) -> str:
    return text(mcp.tool("python", {"code": code, "intent": intent, "timeout": 120}))


def test_an_agent_debugs_a_stripped_binary_through_binbun_mcp(mcp: Mcp, stripped: Path, symbols: dict[str, int]) -> None:
    parse_header = symbols["parse_header"]
    # Stripped, the functions have binbun's own names.
    header_name = f"sub_{parse_header:X}"
    main_name = f"sub_{symbols['main']:X}"
    tools = [tool["name"] for tool in mcp.call("tools/list", {})["result"]["tools"]]
    assert tools == ["python", "api"]

    # The API, as the agent learns it.
    digest = text(mcp.tool("api", {}))
    assert "Debugger (binbun.debugger" in digest and "t.trace_calls(" in digest
    assert "never here" in digest
    module = text(mcp.tool("api", {"query": "debugger"}))
    assert "debugger.launch(argv" in module and "class debugger.Target" in module
    assert "Target.step_out(" in text(mcp.tool("api", {"query": "Target"}))

    # The function binbun found at parse_header's address, nameless.
    found = run(
        mcp,
        f"f = db.functions.get_at({parse_header:#x})\nprint(db.path)\nprint(f.name, hex(f.entry))",
        "Find the header parser",
    )
    assert str(stripped) in found
    assert f"{header_name} {parse_header:#x}" in found

    # Launched under ASLR, stopped at the function with the input in its
    # first argument.
    shown = run(
        mcp,
        "from binbun import debugger\n"
        "from binbun.debugger import Stop\n"
        f"payload = {INPUT!r}\n"
        "t = debugger.launch([db.path], input=payload, db=db, aslr=True)\n"
        "bp = t.breakpoints.add(f)\n"
        "stop = t.run(timeout=20)\n"
        "print(repr(stop))\n"
        "print('hit', isinstance(stop, Stop.Breakpoint) and stop.hit(bp))\n"
        "print('slide', hex(t.slide))\n"
        "data = t.memory.read(t.registers['rdi'], t.registers['rsi'])\n"
        "print('buffer', data)\n"
        "for frame in t.frames()[:2]:\n"
        "    print(frame)",
        "Break at the header parser",
    )
    assert re.search(rf"<Stop\.Breakpoint #\d+ at {parse_header:#x} \(live 0x[0-9a-f]+\)", shown), shown
    assert "hit True" in shown
    slide = int(re.search(r"slide (0x[0-9a-f]+)", shown).group(1), 16)  # type: ignore[union-attr]
    if Path("/proc/sys/kernel/randomize_va_space").read_text().strip() != "0":
        # gdbserver's default would have been 0x555555554000.
        assert slide != 0x5555_5555_4000
    assert f"buffer {INPUT!r}" in shown
    assert f"<Frame 0 at {parse_header:#x}" in shown and f"in {header_name} by registers>" in shown
    assert "<Frame 1 at " in shown and f"in {main_name} by cfi>" in shown

    # Out to main's code, then to the end.
    shown = run(
        mcp,
        "back = t.step_out(timeout=20)\n"
        "print(repr(back))\n"
        "print('in', db.functions.get_containing(back.address)[0].name)\n"
        "print('returned', t.registers['rax'])\n"
        "end = t.run(timeout=20)\n"
        "print(repr(end))\n"
        "print(t.output.stdout)",
        "Step out to main and run to the end",
    )
    assert "<Stop.Step at " in shown and f"in {main_name}" in shown
    assert f"returned {INPUT.index(NEWLINE)}" in shown
    assert "<Stop.Exit code 3" in shown and "header 14 of 29" in shown

    # The crash, with its frames and its C line.
    shown = run(
        mcp,
        "c = debugger.launch([db.path, 'crash'], input=payload, db=db, aslr=True)\n"
        "crash = c.run(timeout=20)\n"
        "print(repr(crash))\n"
        "for frame in c.frames():\n"
        "    print(frame)\n"
        "main = db.functions.get_containing(crash.address)[0]\n"
        "crash_line = main.decompile().lines_of(crash.address)[0]\n"
        "print('line', crash_line.number, crash_line.text.strip())",
        "Run it with crash",
    )
    assert re.search(r"<Stop\.Signal SIGSEGV fault 0x10 at 0x[0-9a-f]+ \(live 0x[0-9a-f]+\)", shown), shown
    assert "<Frame 0 at " in shown and f"in {main_name} by registers>" in shown
    assert re.search(r"line \d+ (if \(.*\) )?\*\(volatile \w+ \*\)16UL = 1;", shown), shown

    # The findings, citing the stops as text and the C lines.
    shown = run(
        mcp,
        "doc = f.decompile()\n"
        "returns = [line for line in doc.lines if line.text.strip().startswith('return')]\n"
        "header = db.findings.create(f, 'The header parser returns the length of the first line', kind='claim',\n"
        "    body=f'Run with {payload!r}: {stop!r}, rdi = the input; step_out: {back!r}, rax = 14.',\n"
        "    evidence=returns)\n"
        "fault = db.findings.create(main, 'main writes to 0x10 when argv[1] is \"crash\"', kind='vulnerability',\n"
        "    body=f'{crash!r} at `{crash_line.text.strip()}`', evidence=[crash_line])\n"
        "print('filed', [(x.title, x.kind) for x in db.findings])\n"
        "print('at', [x.title for x in db.findings.in_function(f)])\n"
        "for x in (header, fault):\n"
        "    print('body', x.body)\n"
        "    print('evidence', [(e.kind, e.quote) for e in x.evidence])",
        "File the findings",
    )
    assert "('The header parser returns the length of the first line', 'claim')" in shown
    assert "('main writes to 0x10 when argv[1] is \"crash\"', 'vulnerability')" in shown
    assert "at ['The header parser returns the length of the first line']" in shown
    # The stops quoted as text, the C lines as evidence.
    assert re.search(rf"body Run with .*<Stop\.Breakpoint #\d+ at {parse_header:#x} .*step_out: <Stop\.Step at ", shown), shown
    assert re.search(r"body <Stop\.Signal SIGSEGV fault 0x10 at .* at `(if \(.*\) )?\*\(volatile \w+ \*\)16UL = 1;`", shown), shown
    assert shown.count("evidence [('lines', ") == 2 and "16UL = 1;" in shown.split("evidence")[-1], shown

    # Released: nothing left.
    shown = run(
        mcp,
        "import os\n"
        "program = os.path.realpath(db.path)\n"
        "pids = [t.pid, c.pid]\n"
        "t.finish(); c.finish()\n"
        "def left():\n"
        "    found = []\n"
        "    for pid in filter(str.isdigit, os.listdir('/proc')):\n"
        "        try:\n"
        "            exe = os.readlink(f'/proc/{pid}/exe')\n"
        "            line = open(f'/proc/{pid}/cmdline', 'rb').read().split(b'\\0')\n"
        "        except OSError:\n"
        "            continue\n"
        "        if exe == program or (b'gdbserver' in line[0] and db.path.encode() in line):\n"
        "            found.append(int(pid))\n"
        "    return found\n"
        "print('left', left(), [os.path.exists(f'/proc/{pid}') for pid in pids])",
        "Release the targets",
    )
    assert "left [] [False, False]" in shown
