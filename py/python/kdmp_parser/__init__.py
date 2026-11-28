"""Root module of `kdmp_parser` Python package."""

#
# `_kdmp_parser` is the native Rust module. It contains the port of all structs/enums/etc. in their original form. The Python package part provides more Pythonic APIs.
#

from ._kdmp_parser import (  # type: ignore
    Context
)

__all__ = [
    "Context"
]
