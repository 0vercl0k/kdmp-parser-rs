// https://clippy.rust-lang.org/main/index.html#trivially_copy_pass_by_ref
#![allow(clippy::trivially_copy_pass_by_ref)]

use pyo3::prelude::*;

mod error;
mod parser;
mod pxe;
mod readers;
mod structs;
mod utils;

/// A basic function to retrieve crate metadata (authors, version, and version components).
/// Note that those metadata reflect the crate itself, not kdmp-parser-rs so the value may differ.
///
#[pyfunction]
fn info() -> PyResult<(&'static str, &'static str, u16, u16, u16)> {
    let crate_authors: &str = env!("CARGO_PKG_AUTHORS");
    let crate_version: &str = env!("CARGO_PKG_VERSION");
    let crate_version_major: u16 = env!("CARGO_PKG_VERSION_MAJOR").parse()?;
    let crate_version_minor: u16 = env!("CARGO_PKG_VERSION_MINOR").parse()?;
    let crate_version_patch: u16 = env!("CARGO_PKG_VERSION_PATCH").parse()?;

    Ok((
        crate_authors,
        crate_version,
        crate_version_major,
        crate_version_minor,
        crate_version_patch,
    ))
}

/// `kdmp_parser._kdmp_parser` is the native rust -> python module
/// the "clean" pythonic interface is exposed directly through `kdmp_parser`
///
#[pymodule]
#[pyo3(name = "_kdmp_parser")]
fn kdmp_parser_module(m: &Bound<'_, PyModule>) -> PyResult<()> {
    // kdmp-parser-rs version and author metadata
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

    // version submodule
    let version: Bound<'_, PyModule> = PyModule::new(m.py(), "version")?;
    version.add_wrapped(wrap_pyfunction!(info))?;
    m.add_submodule(&version)?;

    Ok(())
}
