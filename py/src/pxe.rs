//! Decoding of raw page table entries.
//!
use kdmp_parser::pxe::{Pfn, Pxe, PxeFlags};
use pyo3::prelude::*;

#[pyclass(frozen, eq, hash, from_py_object, module = "kdmp_parser", name = "Pxe")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PyPxe(pub Pxe);

#[pymethods]
#[allow(non_snake_case)]
impl PyPxe {
    #[classattr]
    fn PRESENT() -> u64 {
        *PxeFlags::PRESENT
    }

    #[classattr]
    fn WRITABLE() -> u64 {
        *PxeFlags::WRITABLE
    }

    #[classattr]
    fn USER_ACCESSIBLE() -> u64 {
        *PxeFlags::USER_ACCESSIBLE
    }

    #[classattr]
    fn WRITE_THROUGH() -> u64 {
        *PxeFlags::WRITE_THROUGH
    }

    #[classattr]
    fn CACHE_DISABLED() -> u64 {
        *PxeFlags::CACHE_DISABLED
    }

    #[classattr]
    fn ACCESSED() -> u64 {
        *PxeFlags::ACCESSED
    }

    #[classattr]
    fn DIRTY() -> u64 {
        *PxeFlags::DIRTY
    }

    #[classattr]
    fn LARGE_PAGE() -> u64 {
        *PxeFlags::LARGE_PAGE
    }

    #[classattr]
    fn TRANSITION() -> u64 {
        *PxeFlags::TRANSITION
    }

    #[classattr]
    fn NO_EXECUTE() -> u64 {
        *PxeFlags::NO_EXECUTE
    }

    #[new]
    pub fn new(value: u64) -> Self {
        Self(Pxe::from(value))
    }

    #[staticmethod]
    pub fn from_pfn_and_flags(pfn: u64, flags: u64) -> Self {
        Self(Pxe::new(Pfn::new(pfn), PxeFlags::new(flags)))
    }

    #[getter]
    pub fn value(&self) -> u64 {
        u64::from(self.0)
    }

    #[getter]
    pub fn pfn(&self) -> u64 {
        self.0.pfn.u64()
    }

    #[getter]
    pub fn gpa(&self) -> u64 {
        u64::from(self.0.pfn.gpa())
    }

    #[getter]
    pub fn flags(&self) -> u64 {
        *self.0.flags
    }

    #[getter]
    pub fn present(&self) -> bool {
        self.0.present()
    }

    #[getter]
    pub fn writable(&self) -> bool {
        self.0.writable()
    }

    #[getter]
    pub fn executable(&self) -> bool {
        self.0.executable()
    }

    #[getter]
    pub fn user_accessible(&self) -> bool {
        self.0.user_accessible()
    }

    #[getter]
    pub fn large_page(&self) -> bool {
        self.0.large_page()
    }

    #[getter]
    pub fn transition(&self) -> bool {
        self.0.transition()
    }

    #[getter]
    pub fn write_through(&self) -> bool {
        self.0.flags.write_through()
    }

    #[getter]
    pub fn cache_disabled(&self) -> bool {
        self.0.flags.cache_disabled()
    }

    #[getter]
    pub fn accessed(&self) -> bool {
        self.0.flags.accessed()
    }

    #[getter]
    pub fn dirty(&self) -> bool {
        self.0.flags.dirty()
    }

    #[getter]
    pub fn no_execute(&self) -> bool {
        self.0.flags.no_execute()
    }

    pub fn __int__(&self) -> u64 {
        u64::from(self.0)
    }

    pub fn __repr__(&self) -> String {
        let mut flags = Vec::new();
        for (name, set) in [
            ("P", self.0.present()),
            ("W", self.0.writable()),
            ("U", self.0.user_accessible()),
            ("A", self.0.flags.accessed()),
            ("D", self.0.flags.dirty()),
            ("L", self.0.large_page()),
            ("T", self.0.transition()),
            ("NX", self.0.flags.no_execute()),
        ] {
            if set {
                flags.push(name);
            }
        }

        format!(
            "Pxe(value={:#x}, pfn={:#x}, flags=[{}])",
            u64::from(self.0),
            self.0.pfn.u64(),
            flags.join("|")
        )
    }
}
