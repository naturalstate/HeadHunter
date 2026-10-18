"""
HEADHUNTER entry point.

The implementation now lives in the ``headhunter`` package; this file
stays so the original command keeps working:

    python3 http_security_headers_scanner.py -A https://example.com
"""
import sys

from headhunter.cli import main

if __name__ == "__main__":
    sys.exit(main())
