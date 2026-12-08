"""chain-guard: heuristic security scanner for Scrypto and Move contracts."""

from importlib.metadata import PackageNotFoundError, version

try:
    # Single source of truth: pyproject.toml. Bump there and both agree.
    __version__ = version("chain-guard")
except PackageNotFoundError:  # running from a source tree without install
    __version__ = "0.1.0"

__all__ = ["__version__"]
