"""Command line entry point for guardmerge."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

from .errors import GuardmergeError, InputError
from .loader import load_request_file, parse_case
from .verifier import VerificationEngine


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="guardmerge",
        description="Offline symbolic differential checker for synthetic approval DAG programs.",
    )
    parser.add_argument("request", nargs="?", help="Path to a guardmerge JSON request, or - for stdin")
    parser.add_argument("output_positional", nargs="?", help="Optional output report path")
    parser.add_argument("-f", "--file", dest="file", help="Path to request JSON (alternative to positional)")
    parser.add_argument("-o", "--output", help="Write JSON report to this file instead of stdout")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit 1 when the completed report contains counterexamples; findings otherwise exit 0",
    )
    parser.add_argument("--compact", action="store_true", help="Emit compact JSON")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    source = args.file or args.request

    try:
        obj = _read_request(source)
        case = parse_case(obj, source_name=str(source or "<stdin>"))
        report = VerificationEngine.create(case).run()
        _write_json(report, args.output or args.output_positional, compact=args.compact)
        return 1 if args.strict and not report["ok"] else 0
    except GuardmergeError as exc:
        error_report = {"schema": "guardmerge/1.0", "status": "input_error", "ok": False, "error": exc.to_json()}
        print(json.dumps(error_report, indent=2, ensure_ascii=False), file=sys.stdout)
        return 2
    except (OSError, json.JSONDecodeError) as exc:
        error = InputError(str(exc))
        error_report = {"schema": "guardmerge/1.0", "status": "input_error", "ok": False, "error": error.to_json()}
        print(json.dumps(error_report, indent=2, ensure_ascii=False), file=sys.stdout)
        return 2


def _read_request(source: str | None) -> Any:
    if source is None:
        raise InputError("missing request path (use - for stdin)")
    if source == "-":
        text = sys.stdin.read()
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise InputError(f"invalid JSON on stdin: {exc.msg} line {exc.lineno} col {exc.colno}") from exc
    return load_request_file(source)


def _write_json(report: dict, output: str | None, *, compact: bool) -> None:
    text = json.dumps(
        report,
        ensure_ascii=False,
        separators=(",", ":") if compact else None,
        indent=None if compact else 2,
        sort_keys=False,
    )
    if output:
        Path(output).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
