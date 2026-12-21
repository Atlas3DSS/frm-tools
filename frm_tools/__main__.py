"""Allow `python3 -B -m frm_tools ...` execution."""
from __future__ import annotations

from frm_tools.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
