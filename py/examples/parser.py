#!/usr/bin/env python3
"""
Rough port of `examples/parser.rs`.
"""

import argparse
import sys

import kdmp_parser

CONTEXT_REGISTERS = (
    ("rax", "rbx", "rcx"),
    ("rdx", "rsi", "rdi"),
    ("rip", "rsp", "rbp"),
    ("r8", "r9", "r10"),
    ("r11", "r12", "r13"),
    ("r14", "r15", None),
)


def auto_int(value: str) -> int:
    """Parse a decimal, hexadecimal, or WinDbg-style `fffff805`8102e670` int."""
    return int(value.replace("`", ""), 0)


def dump_context(parser: kdmp_parser.KernelDumpParser) -> None:
    context = parser.context
    for row in CONTEXT_REGISTERS:
        print(
            "  ".join(f"{name}={getattr(context, name):016x}" for name in row if name)
        )
    print(
        f"cs={context.seg_cs:04x}  ss={context.seg_ss:04x}  ds={context.seg_ds:04x}  "
        f"es={context.seg_es:04x}  fs={context.seg_fs:04x}  gs={context.seg_gs:04x}  "
        f"efl={context.eflags:08x}"
    )


def dump_headers(parser: kdmp_parser.KernelDumpParser) -> None:
    headers = parser.headers
    print(f"Signature:                     {headers.signature:#x}")
    print(f"ValidDump:                     {headers.valid_dump:#x}")
    print(f"MajorVersion:                  {headers.major_version}")
    print(f"MinorVersion:                  {headers.minor_version}")
    print(f"DirectoryTableBase:            {headers.directory_table_base:#x}")
    print(f"NumberProcessors:              {headers.number_processors}")
    print(f"BugCheckCode:                  {headers.bug_check_code:#x}")
    print(
        f"BugCheckCodeParameters:        {[hex(p) for p in headers.bug_check_code_parameters]}"
    )
    print(f"KdDebuggerDataBlock:           {headers.kd_debugger_data_block:#x}")
    print(f"DumpType:                      {headers.dump_type}")
    print(f"Comment:                       {headers.comment_text!r}")


def dump_modules(parser: kdmp_parser.KernelDumpParser) -> None:
    for title, modules in (
        ("Kernel modules", parser.kernel_modules),
        ("User modules", parser.user_modules),
    ):
        if not modules:
            continue
        print(f"{title} ({len(modules)}):")
        for module in modules:
            print(f"  {module.start:#018x} - {module.end:#018x}: {module.name}")


def hexdump(
    source: bytes,
    length: int = 0x10,
    separator: str = ".",
    base: int = 0x00,
) -> str:
    """Return the hexdump of `src` argument.
    @param source *MUST* be of type bytes or bytearray
    @param length is the length of items per line
    @param separator is the default character to use if one byte is not printable
    @param base is the start address of the block being hexdump
    @return a string with the hexdump"""
    result = []
    align = 8 * 2 + 2

    for i in range(0, len(source), length):
        chunk = bytearray(source[i : i + length])
        hexa = " ".join(["%02x" % b for b in chunk])
        text = "".join([chr(b) if 0x20 <= b < 0x7F else separator for b in chunk])
        result.append(f"{base + i:#0{align}x}    {hexa:<{3 * length}}    {text}")
    return "\n".join(result)


def dump_memory(
    parser: kdmp_parser.KernelDumpParser,
    addr: int,
    len: int,
    is_physical: bool = False,
    cr3: int | None = None,
):
    if is_physical:
        fn = parser.read_physical
        assert cr3 is not None
    else:
        fn = parser.read_virtual

    data: bytes = fn(addr, len, dtb=cr3)
    if not data:
        space = "physical" if is_physical else "virtual"
        print(f"failed to read {len} bytes at {space} address {addr:#x} ")
        return

    print(hexdump(data, base=addr))
    return


def main() -> int:
    arg_parser = argparse.ArgumentParser(description=__doc__)
    arg_parser.add_argument("dump_path", help="the dump path")
    arg_parser.add_argument(
        "--dump-headers", action="store_true", help="dump the dump headers"
    )
    arg_parser.add_argument(
        "--dump-context-record",
        action="store_true",
        help="dump the context record",
    )
    arg_parser.add_argument(
        "--dump-exception-record",
        action="store_true",
        help="dump the exception record",
    )
    arg_parser.add_argument(
        "--dump-memory",
        type=auto_int,
        nargs="?",
        const=None,
        default=False,
        help="dump memory at this address, or the start of every physical page",
    )
    arg_parser.add_argument(
        "--virt",
        action="store_true",
        help="interpret the address as virtual rather than physical",
    )
    arg_parser.add_argument(
        "--length",
        type=auto_int,
        default=0x100,
        help="number of bytes to dump (only for `dump-memory`)",
    )
    arg_parser.add_argument(
        "--cr3", type=auto_int, help="directory table base for virtual translations"
    )
    arg_parser.add_argument(
        "--dump-modules",
        action="store_true",
        help="dump the list of kernel & user modules",
    )
    args = arg_parser.parse_args()

    parser = kdmp_parser.KernelDumpParser(args.dump_path)
    print(f"{parser.dump_type} with {parser.gpa_count} physical pages")

    if args.dump_headers:
        dump_headers(parser)
    if args.dump_context_record:
        dump_context(parser)
    if args.dump_exception_record:
        print(parser.exception_record)
    if args.dump_modules:
        dump_modules(parser)
    if args.dump_memory is not False:
        assert isinstance(args.dump_memory, int)
        assert isinstance(args.length, int)
        dump_memory(parser, args.dump_memory, args.length, False)

    return 0


if __name__ == "__main__":
    sys.exit(main())
