"""
HEADHUNTER — an HTTP header & cookie recon toolkit.

The package is organised as:
    types        shared type aliases and the generic Issue record
    theme        banner, colour palette, and shared layout constants
    http         the single HTTP request every check shares
    checks/      one module per analysis (headers, cookies, cors, ...)
    render       rich-powered terminal output
    export       JSON / HTML / Markdown writers
    policy       policy-file testing for CI
    cli          argument parsing and the main() entry point
"""

__version__ = "0.3.0"
