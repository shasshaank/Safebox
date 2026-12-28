"""Minimal CLI entry point (`safebox-py`) delegating to the native `safebox` binary."""

from __future__ import annotations

import json
import sys
from typing import Sequence

from .client import SafeBox
from .results import SafeBoxError


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in ("-h", "--help"):
        sys.stdout.write(
            "Usage:\n"
            "  safebox-py version\n"
            "  safebox-py policy-validate <file>\n"
            "  safebox-py policy-id <file>\n"
            "  safebox-py policy-template <strict-offline|local-development|remote-agent|test-verification>\n"
            "  safebox-py review <evidence-dir> [--public-key PEM]\n"
        )
        return 0
    cmd = args[0]
    if cmd == "version":
        sys.stdout.write("safebox-sdk 0.1.0rc1\n")
        return 0
    try:
        sb = SafeBox()
        if cmd == "policy-validate" and len(args) == 2:
            res = sb.validate_policy(args[1])
            sys.stdout.write(json.dumps(res.__dict__, indent=2) + "\n")
            return 0 if res.ok else 1
        if cmd == "policy-id" and len(args) == 2:
            sys.stdout.write(sb.policy_id(args[1]) + "\n")
            return 0
        if cmd == "policy-template" and len(args) == 2:
            sys.stdout.write(json.dumps(sb.policy_template(args[1]), indent=2) + "\n")
            return 0
        if cmd == "review" and len(args) >= 2:
            pub = None
            if len(args) == 4 and args[2] == "--public-key":
                pub = args[3]
            res = sb.review(args[1], public_key=pub)
            sys.stdout.write(json.dumps(res.raw, indent=2) + "\n")
            return 0 if res.ok else 1
    except SafeBoxError as exc:
        sys.stderr.write(f"Error: {exc}\n")
        return 2
    sys.stderr.write(f"Unknown or incomplete command: {' '.join(args)}\n")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
