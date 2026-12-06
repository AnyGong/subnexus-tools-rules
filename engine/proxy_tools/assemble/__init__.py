"""The assemble stage: merge the generated halves into the final client configs in dist/ and verify them.
Run as `python3 -m proxy_tools.assemble`."""
from .pipeline import BUILD_FAILURE_FILENAME, main

__all__ = ["BUILD_FAILURE_FILENAME", "main"]
