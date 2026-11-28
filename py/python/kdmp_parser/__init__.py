"""Root module of `kdmp_parser` Python package."""

#
# `_kdmp_parser` is the native Rust module. It contains the port of all structs/enums/etc. in their original form. The Python package part provides more Pythonic APIs.
#

from ._kdmp_parser import (  # type: ignore
    Context,
    DumpType,
    ExceptionRecord,
    GpaIterator,
    Header,
    KdmpParserError,
    KernelDumpParser,
    Module,
    PageKind,
    PageReadError,
    PartialReadError,
    PhysicalReader,
    Pxe,
    Translation,
    VirtualReader,
    __version__,
    __author__,
)

__all__ = [
    "Context",
    "DumpType",
    "ExceptionRecord",
    "GpaIterator",
    "Header",
    "KdmpParserError",
    "KernelDumpParser",
    "Module",
    "PageKind",
    "PageReadError",
    "PartialReadError",
    "PhysicalReader",
    "Pxe",
    "Translation",
    "VirtualReader",
    "__version__",
    "__author__",
]

