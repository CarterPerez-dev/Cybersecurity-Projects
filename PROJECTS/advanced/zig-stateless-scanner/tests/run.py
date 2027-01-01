"""
©AngelaMos | 2026
run.py

Starts the end-to-end tests with the two scanners that it is given

zig build e2e runs it as root of a new user namespace, because the labs need that.
The first argument is the scanner, the second one the scanner with AF_XDP, and all
others go to unittest. If a program is missing that the tests use, it says which
one and stops.

Connects to:
  build.zig - the e2e step, which builds both scanners
  netlab.py - SCANNER for the two paths, PROGRAMS for what has to be installed
"""

import os
import shutil
import sys
import unittest

import netlab


def main():
    """
    Run the end-to-end tests against two scanner builds, unittest reads the rest
    """
    default, xdp, *selection = sys.argv[1 :]
    missing = [
        name for name in netlab.PROGRAMS if not shutil.which(name, path = netlab.SBIN)
    ]
    if missing:
        sys.exit(f"the end-to-end tests need {', '.join(missing)}")
    netlab.SCANNER["default"] = os.path.abspath(default)
    netlab.SCANNER["xdp"] = os.path.abspath(xdp)
    os.chdir(os.path.dirname(os.path.abspath(__file__)))
    unittest.main(module = None, argv = ["zig build e2e", *selection])


if __name__ == "__main__":
    main()
