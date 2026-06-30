#!/usr/bin/env python3
"""Start script for the security workflow orchestration prototype.

This file intentionally contains no platform logic. It only delegates to the
interface layer so the app can be run with:

    python sec_orchestrator.py ...
"""

from secplatform.cli import main


if __name__ == "__main__":
    raise SystemExit(main())
