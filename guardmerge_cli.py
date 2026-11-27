#!/usr/bin/env python3
"""Convenience launcher so ``python guardmerge_cli.py case.json`` works from a checkout."""

import sys
from pathlib import Path

# Also work under ``python -I``, where the script directory is not prepended.
_ROOT = Path(__file__).resolve().parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from guardmerge.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
