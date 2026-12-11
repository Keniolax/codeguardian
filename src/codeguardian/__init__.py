"""CodeGuardian: explains and ranks security-gate findings on a pull request."""

# One version for the package, the journal rows and --version: pyproject.toml reads the same constant.
from .v2.schema import TOOL_VERSION as __version__  # noqa: F401
