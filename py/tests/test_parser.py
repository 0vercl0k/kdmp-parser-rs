#
# This file is part of kdmp-parser project
#
# Released under MIT License, by 0vercl0k - 2023
#
# With contributions from:
# * masthoon - (github.com/masthoon)
# * hugsy - (github.com/hugsy)
#

import os
import pathlib
import unittest
import kdmp_parser  # type: ignore

TESTDATAS = pathlib.Path(
    os.environ.get(
        "TESTDATAS", pathlib.Path(__file__).absolute().parent.parent / "testsdata"
    )
).absolute()

class TestParserBasic(unittest.TestCase):
    def setUp(self):
        self.minidump_files: list[pathlib.Path] = [
            TESTDATAS / "bmp.dmp",
            TESTDATAS / "full.dmp",
        ]

        return super().setUp()

    def tearDown(self) -> None:
        return super().tearDown()

    def test_parser_context(self):
        expected_values = {
            "bmp.dmp": {
                "rip": 0xFFFFF805108776A0,
                "rbp": 0xFFFFF80513568600,
                "rsp": 0xFFFFF805135684F8,
                "rax": 0x3,
                "rbx": 0xFFFFF8050F4E9F70,
                "rcx": 0x1,
                "rdx": 0xFFFFF805135684D0,
                "r8": 0x3,
                "r9": 0xFFFFF805135684B8,
                "r10": 0x0,
                "r11": 0xFFFFA8848825E000,
                "r12": 0xFFFFF8050F4E9F80,
                "r13": 0xFFFFF80510C3C958,
                "r14": 0x0,
                "r15": 0x52,
                "dtd": 0x6D4000,
            },
            "full.dmp": {
                "rip": 0xFFFFF805108776A0,
                "rbp": 0xFFFFF80513568600,
                "rsp": 0xFFFFF805135684F8,
                "rax": 0x3,
                "rbx": 0xFFFFF8050F4E9F70,
                "rcx": 0x1,
                "rdx": 0xFFFFF805135684D0,
                "r8": 0x3,
                "r9": 0xFFFFF805135684B8,
                "r10": 0x0,
                "r11": 0xFFFFA8848825E000,
                "r12": 0xFFFFF8050F4E9F80,
                "r13": 0xFFFFF80510C3C958,
                "r14": 0x0,
                "r15": 0x52,
                "dtd": 0x6D4000,
            },
        }

        for md in self.minidump_files:
            parser = kdmp_parser.KernelDumpParser(md)
            assert parser.filepath == md

            values = expected_values[md.name]
            assert parser.context is not None
            assert parser.context.rip == values["rip"]
            assert parser.context.rbp == values["rbp"]
            assert parser.context.rsp == values["rsp"]
            assert parser.context.rax == values["rax"]
            assert parser.context.rbx == values["rbx"]
            assert parser.context.rcx == values["rcx"]
            assert parser.context.rdx == values["rdx"]
            assert parser.context.r8 == values["r8"]
            assert parser.context.r9 == values["r9"]
            assert parser.context.r10 == values["r10"]
            assert parser.context.r11 == values["r11"]
            assert parser.context.r12 == values["r12"]
            assert parser.context.r13 == values["r13"]
            assert parser.context.r14 == values["r14"]
            assert parser.context.r15 == values["r15"]

            assert parser.directory_table_base == values["dtd"]

    def test_parser_memory(self):
        parser = kdmp_parser.KernelDumpParser(self.minidump_files[0])
        assert parser.directory_table_base == 0x6D4000

        page = parser.read_physical(0x5000, 0x1000)
        assert page is not None
        assert page[0x34:0x38] == b"MSFT"

        assert parser.translate(0xFFFFF80513370000).gpa == 0x3D555000
        assert parser.translate(0xFFFFF78000000000).gpa == 0x0000000000C2F000

        assert parser.read_virtual(0xFFFFF78000000000, 0x1000) == parser.read_physical(
            0x0000000000C2F000, 0x1000
        )
        assert parser.read_virtual(0xFFFFF80513370000, 0x1000) == parser.read_physical(
            0x000000003D555000, 0x1000
        )

    def test_parser_page_iterator(self):
        parser = kdmp_parser.KernelDumpParser(self.minidump_files[0])

        assert len(parser.pages) > 0
        addr = parser.pages[804]
        assert parser.read_physical(addr, 2) == b"MZ"
