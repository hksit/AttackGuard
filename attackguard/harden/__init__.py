"""ASD hardening: Essential Eight maturity self-assessment + ASD/ISM system hardening checks."""
from __future__ import annotations

import sys


def assess():
    """Run the checks for this operating system and return a Result."""
    if sys.platform == "win32":
        from . import windows
        return windows.run()
    if sys.platform == "darwin":
        from . import macos
        return macos.run()
    from . import linux
    return linux.run()
