//! Translation of [`kdmp_parser::error::Error`] into Python exceptions.
//!
//! The hierarchy exposed to Python is:
//!
//! ```text
//! Exception
//! +-- KdmpParserError            every error the crate reports, except I/O
//!     +-- PageReadError          a single page could not be read
//!     +-- PartialReadError       fewer bytes than asked for were read
//! ```
//!
//! I/O failures (a missing file, a permission problem, ..) are reported as
//! plain [`OSError`] subclasses, which is what a Python caller expects.
use kdmp_parser::error::{Error, PageReadError as RsPageReadError, PxeKind};
use pyo3::create_exception;
use pyo3::exceptions::PyException;
use pyo3::prelude::*;

create_exception!(
    kdmp_parser,
    KdmpParserError,
    PyException,
    "Base class for every error raised by `kdmp_parser` (except I/O errors, \
     which are raised as `OSError`)."
);

create_exception!(
    kdmp_parser,
    PageReadError,
    KdmpParserError,
    "A page could not be read: either a page table entry is not present, or \
     the physical page is missing from the crash-dump.\n\n\
     Attributes: `kind` ('not_present' or 'not_in_dump'), `gva`, `gpa`, `pxe`."
);

create_exception!(
    kdmp_parser,
    PartialReadError,
    KdmpParserError,
    "Fewer bytes than requested could be read.\n\n\
     Attributes: `expected_amount`, `actual_amount`, `reason` (a \
     `PageReadError` instance describing why the read stopped)."
);

/// Name of a [`PxeKind`] as Python sees it.
pub(crate) fn pxe_kind_name(kind: PxeKind) -> &'static str {
    match kind {
        PxeKind::Pml4e => "PML4E",
        PxeKind::Pdpte => "PDPTE",
        PxeKind::Pde => "PDE",
        PxeKind::Pte => "PTE",
    }
}

/// Build a `PageReadError` carrying the details of `e` as attributes.
fn page_read_err(py: Python<'_>, e: &RsPageReadError) -> PyErr {
    let err = PageReadError::new_err(e.to_string());
    let instance = err.value(py);

    let (kind, gva, gpa, pxe) = match e {
        RsPageReadError::NotPresent { gva, which_pxe } => (
            "not_present",
            Some(u64::from(*gva)),
            None,
            Some(pxe_kind_name(*which_pxe)),
        ),
        RsPageReadError::NotInDump { gva, gpa } => (
            "not_in_dump",
            gva.map(|(gva, _)| u64::from(gva)),
            Some(u64::from(*gpa)),
            gva.and_then(|(_, pxe)| pxe).map(pxe_kind_name),
        ),
    };

    // `setattr` on an exception instance cannot fail (they all carry a
    // `__dict__`), but swallowing a failure here would hide the real error, so
    // be loud about it instead.
    instance.setattr("kind", kind).expect("setattr kind");
    instance.setattr("gva", gva).expect("setattr gva");
    instance.setattr("gpa", gpa).expect("setattr gpa");
    instance.setattr("pxe", pxe).expect("setattr pxe");

    err
}

/// Turn a [`kdmp_parser::error::Error`] into the matching Python exception.
pub(crate) fn to_pyerr(py: Python<'_>, e: Error) -> PyErr {
    let msg = e.to_string();
    match e {
        // Let PyO3 pick the right `OSError` subclass (`FileNotFoundError`,
        // `PermissionError`, ..) off the underlying errno.
        Error::Io(io) => PyErr::from(io),
        Error::PageRead(reason) => page_read_err(py, &reason),
        Error::PartialRead {
            expected_amount,
            actual_amount,
            reason,
        } => {
            // The `reason` attribute is a `PageReadError` instance that is
            // built but never raised; it carries the details of why the read
            // stopped where it did.
            let reason = page_read_err(py, &reason).into_value(py);
            let err = PartialReadError::new_err(msg);
            let instance = err.value(py);
            instance
                .setattr("expected_amount", expected_amount)
                .expect("setattr expected_amount");
            instance
                .setattr("actual_amount", actual_amount)
                .expect("setattr actual_amount");
            instance.setattr("reason", reason).expect("setattr reason");

            err
        }
        _ => KdmpParserError::new_err(msg),
    }
}

pub(crate) trait IntoPyResult<T> {
    fn py(self, py: Python<'_>) -> PyResult<T>;
}

impl<T> IntoPyResult<T> for kdmp_parser::error::Result<T> {
    fn py(self, py: Python<'_>) -> PyResult<T> {
        self.map_err(|e| to_pyerr(py, e))
    }
}
