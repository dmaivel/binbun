"""binbun's exec helper, as ``binbun.debugger`` runs it: ``python -m
binbun._exec session <gdbserver> <args>...`` starts gdbserver as a
session leader, ``python -m binbun._exec program <spec>`` (gdbserver's
``--wrapper``) starts the program as its spec says. Not an API: each mode
ends in an exec, and returns only to say why it could not.
"""

from __future__ import annotations

import signal
import sys

from binbun import _native


def main() -> int:
    """Runs the mode ``sys.argv`` names; on failure says why on stderr and
    returns 127, as a shell does for a command it cannot run."""
    # An ignored signal stays ignored across exec, and Python ignores these
    # two: gdbserver and the program get the defaults back.
    for name in ("SIGPIPE", "SIGXFSZ"):
        number = getattr(signal, name, None)
        if number is not None:
            signal.signal(number, signal.SIG_DFL)
    if sys.platform != "linux":
        print("binbun._exec: the debugger's helper runs on Linux only", file=sys.stderr)
        return 127
    error = _native._exec(sys.argv[1:])
    print(f"binbun._exec: {error}", file=sys.stderr)
    return 127


if __name__ == "__main__":
    sys.exit(main())
