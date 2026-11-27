import sys
from pathlib import Path

try:
    from .cli import main
except ImportError:  # Direct execution such as ``python guardmerge``.
    root = Path(__file__).resolve().parent.parent
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    from guardmerge.cli import main

raise SystemExit(main())
