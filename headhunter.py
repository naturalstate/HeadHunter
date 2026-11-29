"""
HEADHUNTER entry point.

The implementation lives in the ``headhunter`` package; this file is a
thin shim so the tool can be run straight from the source tree:

    python3 headhunter.py -A https://example.com
"""
import sys

from headhunter.cli import main

if __name__ == "__main__":
    sys.exit(main())
