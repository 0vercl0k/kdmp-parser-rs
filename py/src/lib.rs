use pyo3::prelude::*;

mod structs;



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
#[pymodule]
#[pyo3(name = "_kdmp_parser")]
fn kdmp_parser_module(m: &Bound<'_, PyModule>) -> PyResult<()> {
    // kdmp crate metadata
    m.add("__version__", kdmp_parser::version::VERSION)?;
    m.add("__author__", kdmp_parser::version::AUTHORS)?;

    // structures
    m.add_class::<structs::PyContext>()?;

    // parser
    Ok(())
}
