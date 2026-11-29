#
# This file is part of kdmp-parser-rs project
#
# Released under MIT License, by 0vercl0k - 2026
#
# With contributions from:
# * hugsy - (github.com/hugsy)
#
import pathlib
import sys

import kdmp_parser

TEST_DIR = pathlib.Path(__file__).absolute().parent
PY_DIR = TEST_DIR.parent
PYTHON_VERSION_FILE = PY_DIR / ".python-version"


def test_kdmp_parser_assumes_py310():
    assert sys.version_info >= (3, 10)

    assert PYTHON_VERSION_FILE.is_file()
    py_file_value = PYTHON_VERSION_FILE.read_text().strip()
    assert py_file_value.startswith("3.10")


def test_kdmp_parser_version_submodule():
    version_info = kdmp_parser.version.info()
    assert isinstance(version_info, tuple)
    assert len(version_info) == 5
    authors, version, major, minor, patch = version_info
    assert isinstance(authors, str)
    assert isinstance(version, str)
    assert isinstance(major, int)
    assert isinstance(minor, int)
    assert isinstance(patch, int)
