use std::fs::File;
use std::path::PathBuf;

use kdmp_parser::map::MappedFileReader;
use kdmp_parser::parse::KernelDumpParser;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use crate::error::IntoPyResult;
use crate::readers::{PyPhysicalReader, PyTranslation, PyVirtualReader};
use crate::structs::{PyContext, PyDumpType, PyExceptionRecord, PyHeader};

/// The kernel parser structure
#[pyclass(unsendable, module = "kdmp_parser", name = "KernelDumpParser")]
pub struct PyKernelDumpParser {
    pub(crate) __dump: KernelDumpParser,
    filepath: PathBuf,
    headers: Py<PyHeader>,
    context: Py<PyContext>,
}

impl PyKernelDumpParser {
    pub fn build(py: Python<'_>, inner: KernelDumpParser, path: PathBuf) -> PyResult<Self> {
        let dump_type = PyDumpType::from(inner.dump_type());
        let headers = Py::new(py, PyHeader::new(py, inner.headers(), dump_type)?)?;
        let context = Py::new(py, PyContext::from(inner.context_record()))?;

        Ok(Self {
            __dump: inner,
            filepath: path,
            headers,
            context,
        })
    }
}

#[pymethods]
impl PyKernelDumpParser {
    pub fn __repr__(&self) -> String {
        format!(
            "KernelDumpParser(path='{}', dump_type={}, gpa_count={})",
            self.filepath.display(),
            self.dump_type().__repr__(),
            self.gpa_count()
        )
    }

    #[new]
    #[pyo3(signature = (path, *, mmap=None))]
    pub fn py_new(py: Python<'_>, path: PathBuf, mmap: Option<bool>) -> PyResult<Self> {
        let inner = match mmap {
            None => KernelDumpParser::new(&path).py(py)?,
            Some(true) => {
                let reader = MappedFileReader::new(&path)?;
                KernelDumpParser::with_reader(reader).py(py)?
            }
            Some(false) => {
                let file = File::open(&path)?;
                KernelDumpParser::with_reader(file).py(py)?
            }
        };

        Self::build(py, inner, path)
    }

    #[staticmethod]
    pub fn from_bytes(py: Python<'_>, data: &Bound<'_, PyBytes>) -> PyResult<Self> {
        let cursor = std::io::Cursor::new(data.as_bytes().to_vec());
        let inner = KernelDumpParser::with_reader(cursor).py(py)?;
        Self::build(py, inner, PathBuf::from(":memory:"))
    }

    #[getter]
    pub fn filepath(&self) -> &PathBuf {
        &self.filepath
    }

    #[getter]
    pub fn dump_type(&self) -> PyDumpType {
        self.__dump.dump_type().into()
    }

    #[getter]
    pub fn headers(&self, py: Python<'_>) -> Py<PyHeader> {
        self.headers.clone_ref(py)
    }

    #[getter]
    pub fn context(&self, py: Python<'_>) -> Py<PyContext> {
        self.context.clone_ref(py)
    }

    #[getter]
    pub fn exception_record(&self, py: Python<'_>) -> Py<PyExceptionRecord> {
        self.headers.get().exception.clone_ref(py)
    }

    #[getter]
    pub fn directory_table_base(&self) -> u64 {
        // omit cr3's pwd/pcd bits
        self.__dump.headers().directory_table_base & !0b11_u64
    }

    #[getter]
    pub fn gpa_count(&self) -> usize {
        self.__dump.gpas().len()
    }

    pub fn gpas(&self) -> PyGpaIterator {
        PyGpaIterator {
            gpas: self.__dump.gpas().map(u64::from).collect(),
            idx: 0,
        }
    }

    #[getter]
    pub fn pages(&self) -> PyGpaIterator {
        self.gpas()
    }

    #[getter]
    pub fn kernel_modules(&self) -> Vec<PyModuleInfo> {
        let mut modules = self
            .__dump
            .kernel_modules()
            .map(|(at, name)| PyModuleInfo {
                name: name.to_string(),
                start: u64::from(at.start),
                end: u64::from(at.end),
            })
            .filter(PyModuleInfo::is_kernel)
            .collect::<Vec<_>>();
        modules.sort_unstable_by_key(|m| m.start);

        modules
    }

    #[getter]
    pub fn user_modules(&self) -> Vec<PyModuleInfo> {
        let mut modules = self
            .__dump
            .user_modules()
            .map(|(at, name)| PyModuleInfo {
                name: name.to_string(),
                start: u64::from(at.start),
                end: u64::from(at.end),
            })
            .filter(|m| !m.is_kernel())
            .collect::<Vec<_>>();
        modules.sort_unstable_by_key(|m| m.start);

        modules
    }

    #[getter]
    pub fn modules(&self) -> Vec<PyModuleInfo> {
        let mut modules = self.kernel_modules();
        modules.extend(self.user_modules());
        modules.sort_unstable_by_key(|m| m.start);

        modules
    }

    pub fn module_at(&self, addr: u64) -> Option<PyModuleInfo> {
        self.modules().into_iter().find(|m| m.__contains__(addr))
    }

    pub fn phys_reader(slf: Py<Self>) -> PyPhysicalReader {
        PyPhysicalReader::new(slf)
    }

    #[pyo3(signature = (dtb=None))]
    pub fn virt_reader(slf: Py<Self>, py: Python<'_>, dtb: Option<u64>) -> PyVirtualReader {
        PyVirtualReader::new(py, slf, dtb)
    }

    pub fn read_physical(
        slf: Py<Self>,
        py: Python<'_>,
        gpa: u64,
        size: usize,
    ) -> PyResult<Bound<'_, PyBytes>> {
        PyPhysicalReader::new(slf).read(py, gpa, size)
    }

    pub fn read_physical_exact(
        slf: Py<Self>,
        py: Python<'_>,
        gpa: u64,
        size: usize,
    ) -> PyResult<Bound<'_, PyBytes>> {
        PyPhysicalReader::new(slf).read_exact(py, gpa, size)
    }

    #[pyo3(signature = (gva, size, dtb=None))]
    pub fn read_virtual(
        slf: Py<Self>,
        py: Python<'_>,
        gva: u64,
        size: usize,
        dtb: Option<u64>,
    ) -> PyResult<Bound<'_, PyBytes>> {
        PyVirtualReader::new(py, slf, dtb).read(py, gva, size)
    }

    #[pyo3(signature = (gva, size, dtb=None))]
    pub fn read_virtual_exact(
        slf: Py<Self>,
        py: Python<'_>,
        gva: u64,
        size: usize,
        dtb: Option<u64>,
    ) -> PyResult<Bound<'_, PyBytes>> {
        PyVirtualReader::new(py, slf, dtb).read_exact(py, gva, size)
    }

    #[pyo3(signature = (gva, dtb=None))]
    pub fn translate(
        slf: Py<Self>,
        py: Python<'_>,
        gva: u64,
        dtb: Option<u64>,
    ) -> PyResult<PyTranslation> {
        PyVirtualReader::new(py, slf, dtb).translate(py, gva)
    }
}

#[pyclass(module = "kdmp_parser", name = "GpaIterator")]
pub struct PyGpaIterator {
    gpas: Vec<u64>,
    idx: usize,
}

#[pymethods]
impl PyGpaIterator {
    pub fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    pub fn __next__(&mut self) -> Option<u64> {
        let gpa = self.gpas.get(self.idx).copied();
        if gpa.is_some() {
            self.idx += 1;
        }

        gpa
    }

    pub fn __len__(&self) -> usize {
        self.gpas.len() - self.idx
    }

    pub fn __length_hint__(&self) -> usize {
        self.__len__()
    }

    pub fn __getitem__(&self, index: usize) -> Option<&u64> {
        self.gpas.get(index)
    }

    pub fn items(&self) -> &Vec<u64> {
        &self.gpas
    }
}

/// Describe a module, user or kernel
#[pyclass(frozen, get_all, module = "kdmp_parser", name = "Module")]
pub struct PyModuleInfo {
    pub name: String,
    pub start: u64,
    pub end: u64,
}

#[pymethods]
impl PyModuleInfo {
    #[getter]
    pub fn size(&self) -> u64 {
        self.end.saturating_sub(self.start)
    }

    #[getter]
    pub fn is_kernel(&self) -> bool {
        self.start.leading_zeros() == 0
    }

    pub fn __contains__(&self, addr: u64) -> bool {
        (self.start..self.end).contains(&addr)
    }

    pub fn __repr__(&self) -> String {
        let module_type = if self.is_kernel() {
            "Kernel module"
        } else {
            "User module"
        };

        format!(
            "Module(name={:?}, start={:#x}, end={:#x}, type={})",
            self.name, self.start, self.end, module_type
        )
    }
}
