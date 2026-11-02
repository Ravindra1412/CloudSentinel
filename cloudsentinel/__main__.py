"""
Execution entry point for CloudSentinel module invocation (python -m cloudsentinel).

Copyright (c) 2026 Ravindra Swami. All rights reserved.
"""

from __future__ import annotations

import sys

from cloudsentinel.cli import main

if __name__ == "__main__":
    sys.exit(main())
