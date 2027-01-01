"""
©AngelaMos | 2026
run.py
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
