//! Physical & virtual memory readers.
//!
use std::io::SeekFrom;

use kdmp_parser::gxa::{Gpa, Gva};
use kdmp_parser::virt::Translation;
use kdmp_parser::{phys, virt};
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use crate::error::IntoPyResult;
use crate::parser::PyKernelDumpParser;
use crate::structs::PyPageKind;

#[pyclass(frozen, get_all, module = "kdmp_parser", name = "Translation")]
pub struct PyTranslation {
    pub pfn: u64,

    pub offset: u64,

    pub page_kind: PyPageKind,

    pub gpa: u64,
    pub writable: bool,
    pub executable: bool,
    pub user_accessible: bool,
}

impl From<&Translation> for PyTranslation {
    fn from(t: &Translation) -> Self {
        Self {
            pfn: t.pfn.u64(),
            offset: t.offset,
            page_kind: t.page_kind.into(),
            gpa: u64::from(t.gpa()),
            writable: t.writable,
            executable: t.executable,
            user_accessible: t.user_accessible,
        }
    }
}

#[pymethods]
impl PyTranslation {
    pub fn __repr__(&self) -> String {
        let mut info = String::from(if self.user_accessible { "u" } else { "k" });
        if self.writable {
            info.push('w');
        } else {
            info.push('r');
        }
        if self.executable {
            info.push('x');
        } else {
            info.push('-');
        }

        format!(
            "Translation(gpa={:#x}, pfn={:#x}, offset={:#x}, page_kind={}, info={})",
            self.gpa,
            self.pfn,
            self.offset,
            self.page_kind.__repr__(),
            info,
        )
    }
}

#[pyclass(unsendable, module = "kdmp_parser", name = "PhysicalReader")]
pub struct PyPhysicalReader {
    parser: Py<PyKernelDumpParser>,
}

impl PyPhysicalReader {
    pub(crate) fn new(parser: Py<PyKernelDumpParser>) -> Self {
        Self { parser }
    }
}

#[pymethods]
impl PyPhysicalReader {
    #[new]
    pub fn py_new(parser: Py<PyKernelDumpParser>) -> Self {
        Self::new(parser)
    }

    #[getter]
    pub fn parser(&self, py: Python<'_>) -> Py<PyKernelDumpParser> {
        self.parser.clone_ref(py)
    }

    pub fn translate(&self, py: Python<'_>, gpa: u64) -> PyResult<u64> {
        let parser = self.parser.borrow(py);
        let offset = phys::Reader::new(&parser.__dump)
            .translate(Gpa::new(gpa))
            .py(py)?;

        match offset {
            SeekFrom::Start(o) => Ok(o),
            // `phys::Reader::translate` only ever yields `SeekFrom::Start`.
            _ => unreachable!(),
        }
    }

    pub fn read_exact<'py>(
        &self,
        py: Python<'py>,
        gpa: u64,
        size: usize,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let parser = self.parser.borrow(py);
        let reader = phys::Reader::new(&parser.__dump);

        PyBytes::new_with(py, size, |buf| reader.read_exact(Gpa::new(gpa), buf).py(py))
    }

    pub fn read<'py>(
        &self,
        py: Python<'py>,
        gpa: u64,
        size: usize,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let parser = self.parser.borrow(py);
        let reader = phys::Reader::new(&parser.__dump);
        let mut buf = vec![0u8; size];
        let read = reader.read(Gpa::new(gpa), &mut buf).py(py)?;

        Ok(PyBytes::new(py, &buf[..read]))
    }

    #[expect(clippy::unused_self, reason = "`__repr__` must be a method")]
    pub fn __repr__(&self) -> String {
        "PhysicalReader()".into()
    }
}

#[pyclass(unsendable, module = "kdmp_parser", name = "VirtualReader")]
pub struct PyVirtualReader {
    parser: Py<PyKernelDumpParser>,
    dtb: u64,
}

impl PyVirtualReader {
    pub(crate) fn new(py: Python<'_>, parser: Py<PyKernelDumpParser>, dtb: Option<u64>) -> Self {
        let dtb = dtb.unwrap_or_else(|| parser.borrow(py).__dump.headers().directory_table_base);

        Self { parser, dtb }
    }

    pub fn reader<'a>(&self, parser: &'a PyKernelDumpParser) -> virt::Reader<'a> {
        virt::Reader::with_dtb(&parser.__dump, Gpa::new(self.dtb))
    }
}

#[pymethods]
impl PyVirtualReader {
    #[new]
    #[pyo3(signature = (parser, dtb=None))]
    pub fn py_new(py: Python<'_>, parser: Py<PyKernelDumpParser>, dtb: Option<u64>) -> Self {
        Self::new(py, parser, dtb)
    }

    #[getter]
    pub fn parser(&self, py: Python<'_>) -> Py<PyKernelDumpParser> {
        self.parser.clone_ref(py)
    }

    #[getter]
    pub fn dtb(&self) -> u64 {
        self.dtb
    }

    pub fn translate(&self, py: Python<'_>, gva: u64) -> PyResult<PyTranslation> {
        let parser = self.parser.borrow(py);
        let translation = self.reader(&parser).translate(Gva::new(gva)).py(py)?;

        Ok((&translation).into())
    }

    pub fn try_translate(&self, py: Python<'_>, gva: u64) -> PyResult<Option<PyTranslation>> {
        let parser = self.parser.borrow(py);
        let translation = self.reader(&parser).try_translate(Gva::new(gva)).py(py)?;

        Ok(translation.as_ref().map(Into::into))
    }

    pub fn read_exact<'py>(
        &self,
        py: Python<'py>,
        gva: u64,
        size: usize,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let parser = self.parser.borrow(py);
        let reader = self.reader(&parser);

        PyBytes::new_with(py, size, |buf| reader.read_exact(Gva::new(gva), buf).py(py))
    }

    pub fn read<'py>(
        &self,
        py: Python<'py>,
        gva: u64,
        size: usize,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let parser = self.parser.borrow(py);
        let reader = self.reader(&parser);
        let mut buf = vec![0u8; size];
        let read = reader.read(Gva::new(gva), &mut buf).py(py)?;

        Ok(PyBytes::new(py, &buf[..read]))
    }

    pub fn try_read_exact<'py>(
        &self,
        py: Python<'py>,
        gva: u64,
        size: usize,
    ) -> PyResult<Option<Bound<'py, PyBytes>>> {
        let parser = self.parser.borrow(py);
        let reader = self.reader(&parser);
        let mut buf = vec![0u8; size];

        match reader.try_read_exact(Gva::new(gva), &mut buf).py(py)? {
            Some(()) => Ok(Some(PyBytes::new(py, &buf))),
            None => Ok(None),
        }
    }

    pub fn __repr__(&self) -> String {
        format!("VirtualReader(dtb={:#x})", self.dtb)
    }
}
