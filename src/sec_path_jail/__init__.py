"""Path jail and safe archive extraction."""

from .core import (
    PathJailError,
    audit_archive,
    is_within,
    resolve_within,
    safe_extract_tar,
    safe_extract_zip,
)

__version__ = "0.1.0"
__all__ = [
    "PathJailError",
    "audit_archive",
    "is_within",
    "resolve_within",
    "safe_extract_tar",
    "safe_extract_zip",
]
