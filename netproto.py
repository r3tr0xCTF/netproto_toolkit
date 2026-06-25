#!/usr/bin/env python3
"""
netproto — Unified CLI entry point for the Network Protocol Security Toolkit.

  netproto fuzz  [args]   Core fuzzing modes: random, mutation, structured, authprobe, inject, exploit, full
  netproto proto [args]   Protocol modules: http, ftp, dns, smtp, proxy, mitm
  netproto adv   [args]   Advanced tools: covfuzz, entropy, recon, rop, cyclic, report

Run 'netproto <subtool> --help' for per-tool usage.

AUTHORIZED USE ONLY.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

_USAGE = """\
netproto — Network Protocol Security Toolkit
Based on: Attacking Network Protocols by James Forshaw (No Starch Press)
AUTHORIZED USE ONLY.

Usage:
  netproto fuzz  [args]   netproto_exploit_toolkit  (random/mutation/structured/authprobe/inject/exploit/full)
  netproto proto [args]   netproto_protocol_modules (http/ftp/dns/smtp/proxy/mitm)
  netproto adv   [args]   netproto_advanced         (covfuzz/entropy/recon/rop/cyclic/report)

Run 'netproto <subtool> --help' for full per-tool usage.
"""


def main() -> int:
    if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help"):
        print(_USAGE)
        return 0

    cmd = sys.argv[1]
    sys.argv = [f"{sys.argv[0]} {cmd}"] + sys.argv[2:]

    if cmd == "fuzz":
        from netproto_exploit_toolkit import main as _main
        return _main()

    if cmd == "proto":
        from netproto_protocol_modules import main as _main
        return _main() or 0

    if cmd == "adv":
        from netproto_advanced import main as _main
        return _main() or 0

    print(f"Unknown command: {cmd!r}\n")
    print(_USAGE)
    return 1


if __name__ == "__main__":
    sys.exit(main())
