use kdmp_parser::structs::{Context, DumpType, ExceptionRecord64, Header64, PageKind};
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use crate::utils;

// region: Dump context
/// The x64 `CONTEXT` record captured when the machine crashed.
#[pyclass(frozen, get_all, module = "kdmp_parser", name = "Context")]
pub struct PyContext {
    pub p1_home: u64,
    pub p2_home: u64,
    pub p3_home: u64,
    pub p4_home: u64,
    pub p5_home: u64,
    pub p6_home: u64,
    pub context_flags: u32,
    pub mxcsr: u32,
    pub seg_cs: u16,
    pub seg_ds: u16,
    pub seg_es: u16,
    pub seg_fs: u16,
    pub seg_gs: u16,
    pub seg_ss: u16,
    pub eflags: u32,
    pub dr0: u64,
    pub dr1: u64,
    pub dr2: u64,
    pub dr3: u64,
    pub dr6: u64,
    pub dr7: u64,
    pub rax: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rbx: u64,
    pub rsp: u64,
    pub rbp: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
    pub control_word: u16,
    pub status_word: u16,
    pub tag_word: u8,
    pub error_opcode: u16,
    pub error_offset: u32,
    pub error_selector: u16,
    pub data_offset: u32,
    pub data_selector: u16,
    pub mxcsr2: u32,
    pub mxcsr_mask: u32,
    pub float_registers: Vec<u128>,
    pub xmm_registers: Vec<u128>,
    pub vector_register: Vec<u128>,
    pub vector_control: u64,
    pub debug_control: u64,
    pub last_branch_to_rip: u64,
    pub last_branch_from_rip: u64,
    pub last_exception_to_rip: u64,
    pub last_exception_from_rip: u64,
}

impl From<&Context> for PyContext {
    fn from(c: &Context) -> Self {
        Self {
            p1_home: c.p1_home,
            p2_home: c.p2_home,
            p3_home: c.p3_home,
            p4_home: c.p4_home,
            p5_home: c.p5_home,
            p6_home: c.p6_home,
            context_flags: c.context_flags,
            mxcsr: c.mxcsr,
            seg_cs: c.seg_cs,
            seg_ds: c.seg_ds,
            seg_es: c.seg_es,
            seg_fs: c.seg_fs,
            seg_gs: c.seg_gs,
            seg_ss: c.seg_ss,
            eflags: c.eflags,
            dr0: c.dr0,
            dr1: c.dr1,
            dr2: c.dr2,
            dr3: c.dr3,
            dr6: c.dr6,
            dr7: c.dr7,
            rax: c.rax,
            rcx: c.rcx,
            rdx: c.rdx,
            rbx: c.rbx,
            rsp: c.rsp,
            rbp: c.rbp,
            rsi: c.rsi,
            rdi: c.rdi,
            r8: c.r8,
            r9: c.r9,
            r10: c.r10,
            r11: c.r11,
            r12: c.r12,
            r13: c.r13,
            r14: c.r14,
            r15: c.r15,
            rip: c.rip,
            control_word: c.control_word,
            status_word: c.status_word,
            tag_word: c.tag_word,
            error_opcode: c.error_opcode,
            error_offset: c.error_offset,
            error_selector: c.error_selector,
            data_offset: c.data_offset,
            data_selector: c.data_selector,
            mxcsr2: c.mxcsr2,
            mxcsr_mask: c.mxcsr_mask,
            float_registers: c.float_registers.to_vec(),
            xmm_registers: c.xmm_registers.to_vec(),
            vector_register: c.vector_register.to_vec(),
            vector_control: c.vector_control,
            debug_control: c.debug_control,
            last_branch_to_rip: c.last_branch_to_rip,
            last_branch_from_rip: c.last_branch_from_rip,
            last_exception_to_rip: c.last_exception_to_rip,
            last_exception_from_rip: c.last_exception_from_rip,
        }
    }
}

#[pymethods]
impl PyContext {
    pub fn __repr__(&self) -> String {
        format!(
            "Context(rip={:#x}, rsp={:#x}, rbp={:#x}, rax={:#x})",
            self.rip, self.rsp, self.rbp, self.rax
        )
    }
}

// endregion: Dump context


#[pyclass(
    eq,
    eq_int,
    frozen,
    hash,
    from_py_object,
    module = "kdmp_parser",
    name = "DumpType"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PyDumpType {
    Full = 0x1,
    Bmp = 0x5,
    LiveKernelMemory = 0x6,
    KernelMemory = 0x8,
    KernelAndUserMemory = 0x9,
    CompleteMemory = 0xa,
}

impl From<DumpType> for PyDumpType {
    fn from(value: DumpType) -> Self {
        match value {
            DumpType::Full => Self::Full,
            DumpType::Bmp => Self::Bmp,
            DumpType::LiveKernelMemory => Self::LiveKernelMemory,
            DumpType::KernelMemory => Self::KernelMemory,
            DumpType::KernelAndUserMemory => Self::KernelAndUserMemory,
            DumpType::CompleteMemory => Self::CompleteMemory,
        }
    }
}

#[pymethods]
impl PyDumpType {
    #[getter]
    pub fn value(&self) -> u32 {
        *self as u32
    }

    pub fn __int__(&self) -> u32 {
        *self as u32
    }

    pub fn __str__(&self) -> String {
        format!("{self:?}")
    }

    pub fn __repr__(&self) -> String {
        format!("DumpType.{self:?}")
    }
}


#[pyclass(frozen, get_all, module = "kdmp_parser", name = "ExceptionRecord")]
pub struct PyExceptionRecord {
    pub exception_code: u32,
    pub exception_flags: u32,
    pub exception_record: u64,
    pub exception_address: u64,
    pub number_parameters: u32,
    pub exception_information: Vec<u64>,
}

impl From<&ExceptionRecord64> for PyExceptionRecord {
    fn from(e: &ExceptionRecord64) -> Self {
        Self {
            exception_code: e.exception_code,
            exception_flags: e.exception_flags,
            exception_record: e.exception_record,
            exception_address: e.exception_address,
            number_parameters: e.number_parameters,
            exception_information: e.exception_information.to_vec(),
        }
    }
}

#[pymethods]
impl PyExceptionRecord {
    pub fn __repr__(&self) -> String {
        format!(
            "ExceptionRecord(exception_code={:#x}, exception_address={:#x})",
            self.exception_code, self.exception_address
        )
    }
}

/// `DUMP_HEADER64`.
#[pyclass(frozen, get_all, module = "kdmp_parser", name = "Header")]
pub struct PyHeader {
    pub signature: u32,
    pub valid_dump: u32,
    pub major_version: u32,
    pub minor_version: u32,
    pub directory_table_base: u64,
    pub pfn_database: u64,
    pub ps_loaded_module_list: u64,
    pub ps_active_process_head: u64,
    pub machine_image_type: u32,
    pub number_processors: u32,
    pub bug_check_code: u32,
    pub bug_check_code_parameters: Vec<u64>,
    pub version_user: Py<PyBytes>,
    pub kd_debugger_data_block: u64,
    pub physical_memory_block_buffer: Py<PyBytes>,
    pub context_record_buffer: Py<PyBytes>,
    pub exception: Py<PyExceptionRecord>,
    pub dump_type: PyDumpType,
    pub required_dump_space: i64,
    pub system_time: i64,
    pub comment: Py<PyBytes>,
    pub system_up_time: i64,
    pub minidump_fields: u32,
    pub secondary_data_state: u32,
    pub product_type: u32,
    pub suite_mask: u32,
    pub writer_status: u32,
    pub kd_secondary_version: u8,
    pub attributes: u32,
    pub boot_id: u32,
}

impl PyHeader {
    pub(crate) fn new(py: Python<'_>, h: &Header64, dump_type: PyDumpType) -> PyResult<Self> {
        Ok(Self {
            signature: h.signature,
            valid_dump: h.valid_dump,
            major_version: h.major_version,
            minor_version: h.minor_version,
            directory_table_base: h.directory_table_base,
            pfn_database: h.pfn_database,
            ps_loaded_module_list: h.ps_loaded_module_list,
            ps_active_process_head: h.ps_active_process_head,
            machine_image_type: h.machine_image_type,
            number_processors: h.number_processors,
            bug_check_code: h.bug_check_code,
            bug_check_code_parameters: h.bug_check_code_parameters.to_vec(),
            version_user: PyBytes::new(py, &h.version_user).unbind(),
            kd_debugger_data_block: h.kd_debugger_data_block,
            physical_memory_block_buffer: PyBytes::new(py, &h.physical_memory_block_buffer)
                .unbind(),
            context_record_buffer: PyBytes::new(py, &h.context_record_buffer).unbind(),
            exception: Py::new(py, PyExceptionRecord::from(&h.exception))?,
            dump_type,
            required_dump_space: h.required_dump_space,
            system_time: h.system_time,
            comment: PyBytes::new(py, &h.comment).unbind(),
            system_up_time: h.system_up_time,
            minidump_fields: h.minidump_fields,
            secondary_data_state: h.secondary_data_state,
            product_type: h.product_type,
            suite_mask: h.suite_mask,
            writer_status: h.writer_status,
            kd_secondary_version: h.kd_secondary_version,
            attributes: h.attributes,
            boot_id: h.boot_id,
        })
    }
}

#[pymethods]
impl PyHeader {
    #[getter]
    pub fn comment_text(&self, py: Python<'_>) -> String {
        utils::read_until_nul(self.comment.bind(py).as_bytes())
    }


    #[getter]
    pub fn version_user_text(&self, py: Python<'_>) -> String {
        utils::read_until_nul(self.version_user.bind(py).as_bytes())
    }

    pub fn __repr__(&self, py: Python<'_>) -> String {
        format!(
            "Header(dump_type={}, major_version={}, minor_version={}, \
             number_processors={}, bug_check_code={:#x}, comment={:?})",
            self.dump_type.__repr__(),
            self.major_version,
            self.minor_version,
            self.number_processors,
            self.bug_check_code,
            utils::read_until_nul(self.comment.bind(py).as_bytes())
        )
    }
}

#[pyclass(
    eq,
    eq_int,
    frozen,
    hash,
    from_py_object,
    module = "kdmp_parser",
    name = "PageKind"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PyPageKind {
    Normal = 0,
    Large = 1,
    Huge = 2,
}

impl From<PageKind> for PyPageKind {
    fn from(value: PageKind) -> Self {
        match value {
            PageKind::Normal => Self::Normal,
            PageKind::Large => Self::Large,
            PageKind::Huge => Self::Huge,
        }
    }
}

impl From<PyPageKind> for PageKind {
    fn from(value: PyPageKind) -> Self {
        match value {
            PyPageKind::Normal => Self::Normal,
            PyPageKind::Large => Self::Large,
            PyPageKind::Huge => Self::Huge,
        }
    }
}

#[pymethods]
impl PyPageKind {
    #[getter]
    pub fn size(&self) -> u64 {
        PageKind::from(*self).len()
    }

    pub fn page_offset(&self, addr: u64) -> u64 {
        PageKind::from(*self).page_offset(addr)
    }

    pub fn __str__(&self) -> String {
        format!("{self:?}")
    }

    pub fn __repr__(&self) -> String {
        format!("PageKind.{self:?}")
    }
}