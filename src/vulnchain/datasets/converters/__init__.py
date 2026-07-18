"""Per-dataset converters that produce :class:`UniformVulnRecord` instances.

Each converter is a pure row-level function (no I/O, no LLM, no global
state) so it can be tested in isolation with synthetic input. The
notebooks (or future CLI) wire them up to the actual data sources.
"""

from .cvefixes import from_cvefixes_row
from .vudenc import from_vudenc_entry

__all__ = ["from_cvefixes_row", "from_vudenc_entry"]
