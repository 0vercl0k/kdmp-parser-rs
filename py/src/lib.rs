// https://clippy.rust-lang.org/main/index.html#trivially_copy_pass_by_ref
#![allow(clippy::trivially_copy_pass_by_ref)]

use pyo3::prelude::*;

mod error;
mod parser;
mod pxe;
mod readers;
mod structs;
mod utils;

#[pymodule]
#[pyo3(name = "version")]
fn version_module(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let crate_authors: &str = env!("CARGO_PKG_AUTHORS");
    let crate_version: &str = env!("CARGO_PKG_VERSION");
    let crate_version_major: u16 = env!("CARGO_PKG_VERSION_MAJOR").parse()?;
    let crate_version_minor: u16 = env!("CARGO_PKG_VERSION_MINOR").parse()?;
    let crate_version_patch: &str = env!("CARGO_PKG_VERSION_PATCH");

    m.add("__version__", crate_version)?;
    m.add("__author__", crate_authors)?;
    m.add("major", crate_version_major)?;
    m.add("minor", crate_version_minor)?;
    m.add("patch", crate_version_patch)?;

    Ok(())
}

/// `kdmp_parser._kdmp_parser` is the native rust -> python module
/// the "clean" pythonic interface is exposed directly through `kdmp_parser`
///
#[pymodule]
#[pyo3(name = "_kdmp_parser")]
fn kdmp_parser_module(m: &Bound<'_, PyModule>) -> PyResult<()> {
    // crate metadata
    m.add("__version__", kdmp_parser::version::VERSION)?;
    m.add("__author__", kdmp_parser::version::AUTHORS)?;

    // errors
    m.add(
        "KdmpParserError",
        m.py().get_type::<error::KdmpParserError>(),
    )?;
    m.add("PageReadError", m.py().get_type::<error::PageReadError>())?;
    m.add(
        "PartialReadError",
        m.py().get_type::<error::PartialReadError>(),
    )?;

    // structs
    m.add_class::<structs::PyDumpType>()?;
    m.add_class::<structs::PyPageKind>()?;
    m.add_class::<structs::PyHeader>()?;
    m.add_class::<structs::PyContext>()?;
    m.add_class::<structs::PyExceptionRecord>()?;

    // parser
    m.add_class::<parser::PyKernelDumpParser>()?;
    m.add_class::<parser::PyModuleInfo>()?;
    m.add_class::<parser::PyGpaIterator>()?;

    // readers
    m.add_class::<readers::PyPhysicalReader>()?;
    m.add_class::<readers::PyVirtualReader>()?;
    m.add_class::<readers::PyTranslation>()?;

    // pxe
    m.add_class::<pxe::PyPxe>()?;

    Ok(())
}
