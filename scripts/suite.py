#!/usr/bin/env python3
"""Inspect historical comparisons for a pair of musl revisions."""

import subprocess
import sys

from suite.ordering import main

if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        sys.exit(f"Suite failed: {error}")
