// Axel '0vercl0k' Souchet - May 30 2023
//! This contains types that are useful to manipulate
//! Guest Virtual Addresses ([`Gva`]) and Guest Physical Addresses ([`Gpa`]).
//! Because ultimately they are both [`u64`] under the hood, a lot of operations
//! apply to both [`Gva`] & [`Gpa`] ([`Gxa::page_align`], etc.) and those are
//! implemented into the parent trait [`Gxa`].
//!
//! # Examples
//!
//! ```
//! use kdmp_parser::gxa::{Gxa, Gva};
//! let gva = Gva::new(1337);
//! let page_aligned_gva = gva.page_align();
//! let page_offset = gva.offset();
//! ```
use std::fmt::{self, Debug, Display};
use std::num::ParseIntError;
use std::ops::{Add, AddAssign};
use std::str::FromStr;

use crate::pxe::Pfn;
use crate::structs::PageKind;

/// A bunch of useful methods to manipulate 64-bit addresses of
/// any kind.
pub trait Gxa: Sized + Default + Copy + From<u64> {
    /// Get the underlying [`u64`] out of it.
    fn u64(&self) -> u64;

    /// Get the page offset.
    fn offset(&self) -> u64 {
        self.u64() & 0xf_ff
    }

    /// Is it page aligned?
    #[must_use]
    fn page_aligned(&self) -> bool {
        self.offset() == 0
    }

    /// Page-align it.
    #[must_use]
    fn page_align(&self) -> Self {
        Self::from(self.u64() & !0xf_ff)
    }

    /// Get the next aligned page.
    #[must_use]
    fn next_aligned_page(self) -> Self {
        Self::from(
            self.page_align()
                .u64()
                .checked_add(PageKind::Normal.len())
                .expect("Cannot overflow"),
        )
    }

    #[must_use]
    fn checked_add(self, offset: u64) -> Option<Self> {
        self.u64().checked_add(offset).map(Self::from)
    }
}

/// Strong type for Guest Physical Addresses.
///
/// # Examples
///
/// ```
/// # use kdmp_parser::gxa::{Gxa, Gpa};
/// # fn main() {
/// let gpa = Gpa::new(0x1337_123);
/// assert_eq!(gpa.offset(), 0x123);
/// assert_eq!(gpa.page_aligned(), false);
/// let aligned_gpa = gpa.page_align();
/// assert_eq!(aligned_gpa.u64(), 0x1337_000);
/// assert_eq!(aligned_gpa.page_aligned(), true);
/// let next_gpa = gpa.next_aligned_page();
/// assert_eq!(next_gpa.u64(), 0x1338_000);
/// # }
/// ```
#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq, Default, PartialOrd, Ord)]
pub struct Gpa(u64);

impl Gpa {
    /// Create a new [`Gpa`].
    ///
    /// # Examples
    ///
    /// ```
    /// # use kdmp_parser::gxa::{Gxa, Gpa};
    /// # fn main() {
    /// let gpa = Gpa::new(1337);
    /// # }
    /// ```
    #[must_use]
    pub const fn new(addr: u64) -> Self {
        Self(addr)
    }

    /// Create a new [`Gpa`] from a Page Frame Number or PFN.
    ///
    /// # Examples
    ///
    /// ```
    /// # use kdmp_parser::pxe::Pfn;
    /// # use kdmp_parser::gxa::{Gxa, Gpa};
    /// # fn main() {
    /// let gpa = Gpa::from_pfn(Pfn::new(0x1337));
    /// assert_eq!(gpa.u64(), 0x1337_000);
    /// # }
    /// ```
    #[must_use]
    pub const fn from_pfn(pfn: Pfn) -> Self {
        Self(pfn.u64() << (4 * 3))
    }

    /// Create a new [`Gpa`] from a Page Frame Number or PFN and an added
    /// offset.
    ///
    /// # Examples
    ///
    /// ```
    /// # use kdmp_parser::pxe::Pfn;
    /// # use kdmp_parser::gxa::{Gxa, Gpa};
    /// # fn main() {
    /// let gpa = Gpa::from_pfn_with_offset(Pfn::new(0x1337), 0x11);
    /// assert_eq!(gpa.u64(), 0x1337_011);
    /// # }
    /// ```
    #[must_use]
    pub const fn from_pfn_with_offset(pfn: Pfn, offset: u64) -> Self {
        // XXX: We can't use `.u64()` here because `Gxa` trait is non const
        // because const trait aren't stable.
        let base = pfn.u64() << (4 * 3);

        Self(base + offset)
    }

    /// Get the Page Frame Number from a [`Gpa`].
    ///
    /// # Examples
    ///
    /// ```
    /// # use kdmp_parser::gxa::{Gxa, Gpa};
    /// # fn main() {
    /// let gpa = Gpa::new(0x1337_337);
    /// assert_eq!(gpa.pfn().u64(), 0x1337);
    /// # }
    /// ```
    #[must_use]
    pub const fn pfn(&self) -> Pfn {
        Pfn::new(self.0 >> (4 * 3))
    }
}

/// Operator + for [`Gpa`].
impl Add<u64> for Gpa {
    type Output = Self;

    fn add(self, rhs: u64) -> Self::Output {
        Self::new(self.0 + rhs)
    }
}

/// Operators += for [`Gpa`].
impl AddAssign for Gpa {
    fn add_assign(&mut self, rhs: Self) {
        self.0 += rhs.0;
    }
}

impl AddAssign<u64> for Gpa {
    fn add_assign(&mut self, rhs: u64) {
        self.0 += rhs;
    }
}

impl Gxa for Gpa {
    /// Get the underlying [`u64`].
    ///
    /// # Examples
    ///
    /// ```
    /// # use kdmp_parser::gxa::{Gxa, Gpa};
    /// # fn main() {
    /// let gpa = Gpa::new(1337);
    /// assert_eq!(gpa.u64(), 1337);
    /// # }
    /// ```
    fn u64(&self) -> u64 {
        self.0
    }
}

/// Convert a [`u64`] into a [`Gpa`].
impl From<u64> for Gpa {
    /// Create a [`Gpa`] from a [`u64`].
    ///
    /// # Examples
    ///
    /// ```
    /// # use kdmp_parser::gxa::{Gxa, Gpa};
    /// # fn main() {
    /// let gpa = Gpa::from(0xdeadbeef_baadc0de);
    /// assert_eq!(u64::from(gpa), 0xdeadbeef_baadc0de);
    /// # }
    /// ```
    fn from(value: u64) -> Self {
        Gpa(value)
    }
}

/// Convert a [`Gpa`] into a [`u64`].
impl From<Gpa> for u64 {
    /// Create a [`u64`] from a [`Gpa`].
    ///
    /// # Examples
    ///
    /// ```
    /// # use kdmp_parser::gxa::{Gxa, Gpa};
    /// # fn main() {
    /// let gpa = Gpa::new(0xdeadbeef_baadc0de);
    /// let gpa_u64: u64 = gpa.into();
    /// assert_eq!(gpa_u64, 0xdeadbeef_baadc0de);
    /// assert_eq!(u64::from(gpa), 0xdeadbeef_baadc0de);
    /// # }
    /// ```
    fn from(value: Gpa) -> Self {
        value.0
    }
}

/// Convert a [`&Gpa`][`Gpa`] into a [`u64`].
impl From<&Gpa> for u64 {
    /// Create a [`u64`] from a [`&Gpa`][`Gpa`].
    ///
    /// # Examples
    ///
    /// ```
    /// # use kdmp_parser::gxa::{Gxa, Gpa};
    /// # fn main() {
    /// let gpa = Gpa::new(0xdeadbeef_baadc0de);
    /// let gpa_p = &gpa;
    /// let gpa_u64: u64 = gpa_p.into();
    /// assert_eq!(gpa_u64, 0xdeadbeef_baadc0de);
    /// assert_eq!(u64::from(gpa_p), 0xdeadbeef_baadc0de);
    /// # }
    /// ```
    fn from(value: &Gpa) -> Self {
        value.0
    }
}

/// Format a [`Gpa`] as a string.
impl Display for Gpa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "GPA:{:#x}", self.0)
    }
}

/// Parse a [`Gpa`] from a string.
impl FromStr for Gpa {
    type Err = ParseIntError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.replace('`', "");

        Ok(Gpa::new(u64::from_str_radix(
            s.trim_start_matches("0x"),
            16,
        )?))
    }
}

/// Strong type for Guest Virtual Addresses.
///
/// # Examples
///
/// ```
/// # use kdmp_parser::gxa::{Gxa, Gva};
/// # fn main() {
/// let gva = Gva::new(0x1337_fff);
/// assert_eq!(gva.offset(), 0xfff);
/// assert_eq!(gva.page_aligned(), false);
/// let aligned_gva = gva.page_align();
/// assert_eq!(aligned_gva.u64(), 0x1337_000);
/// assert_eq!(aligned_gva.page_aligned(), true);
/// let next_gva = gva.next_aligned_page();
/// assert_eq!(next_gva.u64(), 0x1338_000);
/// # }
/// ```
#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq, Default, PartialOrd, Ord)]
pub struct Gva(u64);

impl Gva {
    /// Create a new [`Gva`].
    ///
    /// # Examples
    ///
    /// ```
    /// # use kdmp_parser::gxa::Gva;
    /// # fn main() {
    /// let gva = Gva::new(0xdeadbeef);
    /// # }
    /// ```
    #[must_use]
    pub const fn new(addr: u64) -> Self {
        Self(addr)
    }

    /// Get the PTE index of the [`Gva`].
    ///
    /// # Examples
    ///
    /// ```
    /// # use kdmp_parser::gxa::Gva;
    /// # fn main() {
    /// let first = Gva::new(0xff_ff_b9_dc_ee_77_31_37);
    /// assert_eq!(first.pte_idx(), 371);
    /// let second = Gva::new(0xff_ff_11_22_33_44_55_66);
    /// assert_eq!(second.pte_idx(), 0x45);
    /// # }
    /// ```
    #[allow(clippy::erasing_op, clippy::identity_op)]
    #[must_use]
    pub const fn pte_idx(&self) -> u64 {
        (self.0 >> (12 + (9 * 0))) & 0b1_1111_1111
    }

    /// Get the PDE index of the [`Gva`].
    ///
    /// # Examples
    ///
    /// ```
    /// # use kdmp_parser::gxa::Gva;
    /// # fn main() {
    /// let first = Gva::new(0xff_ff_b9_dc_ee_77_31_37);
    /// assert_eq!(first.pde_idx(), 371);
    /// let second = Gva::new(0xff_ff_11_22_33_44_55_66);
    /// assert_eq!(second.pde_idx(), 0x19a);
    /// # }
    /// ```
    #[allow(clippy::identity_op)]
    #[must_use]
    pub const fn pde_idx(&self) -> u64 {
        (self.0 >> (12 + (9 * 1))) & 0b1_1111_1111
    }

    /// Get the PDPE offset of the [`Gva`].
    ///
    /// # Examples
    ///
    /// ```
    /// # use kdmp_parser::gxa::Gva;
    /// # fn main() {
    /// let first = Gva::new(0xff_ff_b9_dc_ee_77_31_37);
    /// assert_eq!(first.pdpe_idx(), 371);
    /// let second = Gva::new(0xff_ff_11_22_33_44_55_66);
    /// assert_eq!(second.pdpe_idx(), 0x88);
    /// # }
    /// ```
    #[must_use]
    pub const fn pdpe_idx(&self) -> u64 {
        (self.0 >> (12 + (9 * 2))) & 0b1_1111_1111
    }

    /// Get the PML4 index of the [`Gva`].
    ///
    /// # Examples
    ///
    /// ```
    /// # use kdmp_parser::gxa::Gva;
    /// # fn main() {
    /// let first = Gva::new(0xff_ff_b9_dc_ee_77_31_37);
    /// assert_eq!(first.pml4e_idx(), 371);
    /// let second = Gva::new(0xff_ff_11_22_33_44_55_66);
    /// assert_eq!(second.pml4e_idx(), 0x22);
    /// # }
    /// ```
    #[must_use]
    pub fn pml4e_idx(&self) -> u64 {
        (self.0 >> (12 + (9 * 3))) & 0b1_1111_1111
    }

    /// Get the PTE offset of the [`Gva`].
    ///
    /// # Examples
    ///
    /// ```
    /// # use kdmp_parser::gxa::Gva;
    /// # use kdmp_parser::pxe::Pfn;
    /// # fn main() {
    /// let first = Gva::new(0xff_ff_b9_dc_ee_77_31_37);
    /// assert_eq!(first.pte_offset(), 371 * (size_of::<Pfn>() as u64));
    /// let second = Gva::new(0xff_ff_11_22_33_44_55_66);
    /// assert_eq!(second.pte_offset(), 0x45 * (size_of::<Pfn>() as u64));
    /// # }
    /// ```
    #[allow(clippy::erasing_op, clippy::identity_op)]
    #[must_use]
    pub const fn pte_offset(&self) -> u64 {
        self.pte_idx() * (size_of::<Pfn>() as u64)
    }

    /// Get the PDE offset of the [`Gva`].
    ///
    /// # Examples
    ///
    /// ```
    /// # use kdmp_parser::gxa::Gva;
    /// # use kdmp_parser::pxe::Pfn;
    /// # fn main() {
    /// let first = Gva::new(0xff_ff_b9_dc_ee_77_31_37);
    /// assert_eq!(first.pde_offset(), 371 * (size_of::<Pfn>() as u64));
    /// let second = Gva::new(0xff_ff_11_22_33_44_55_66);
    /// assert_eq!(second.pde_offset(), 0x19a * (size_of::<Pfn>() as u64));
    /// # }
    /// ```
    #[allow(clippy::identity_op)]
    #[must_use]
    pub const fn pde_offset(&self) -> u64 {
        self.pde_idx() * (size_of::<Pfn>() as u64)
    }

    /// Get the PDPE offset of the [`Gva`].
    ///
    /// # Examples
    ///
    /// ```
    /// # use kdmp_parser::gxa::Gva;
    /// # use kdmp_parser::pxe::Pfn;
    /// # fn main() {
    /// let first = Gva::new(0xff_ff_b9_dc_ee_77_31_37);
    /// assert_eq!(first.pdpe_offset(), 371 * (size_of::<Pfn>() as u64));
    /// let second = Gva::new(0xff_ff_11_22_33_44_55_66);
    /// assert_eq!(second.pdpe_offset(), 0x88 * (size_of::<Pfn>() as u64));
    /// # }
    /// ```
    #[must_use]
    pub const fn pdpe_offset(&self) -> u64 {
        self.pdpe_idx() * (size_of::<Pfn>() as u64)
    }

    /// Get the PML4 offset of the [`Gva`].
    ///
    /// # Examples
    ///
    /// ```
    /// # use kdmp_parser::gxa::Gva;
    /// # use kdmp_parser::pxe::Pfn;
    /// # fn main() {
    /// let first = Gva::new(0xff_ff_b9_dc_ee_77_31_37);
    /// assert_eq!(first.pml4e_offset(), 371 * (size_of::<Pfn>() as u64));
    /// let second = Gva::new(0xff_ff_11_22_33_44_55_66);
    /// assert_eq!(second.pml4e_offset(), 0x22 * (size_of::<Pfn>() as u64));
    /// # }
    /// ```
    #[must_use]
    pub fn pml4e_offset(&self) -> u64 {
        self.pml4e_idx() * (size_of::<Pfn>() as u64)
    }
}

/// Operator + for [`Gva`].
impl Add<u64> for Gva {
    type Output = Self;

    fn add(self, rhs: u64) -> Self::Output {
        Self::new(self.0 + rhs)
    }
}

/// Operators += for [`Gva`].
impl AddAssign for Gva {
    fn add_assign(&mut self, rhs: Self) {
        self.0 += rhs.0;
    }
}

impl AddAssign<u64> for Gva {
    fn add_assign(&mut self, rhs: u64) {
        self.0 += rhs;
    }
}

impl Gxa for Gva {
    /// Get the underlying `u64`.
    ///
    /// # Examples
    ///
    /// ```
    /// # use kdmp_parser::gxa::{Gxa, Gva};
    /// # fn main() {
    /// let gva = Gva::new(0xdeadbeef);
    /// assert_eq!(gva.u64(), 0xdeadbeef);
    /// # }
    /// ```
    fn u64(&self) -> u64 {
        self.0
    }
}

/// Convert a [`Gva`] into a [`u64`].
impl From<u64> for Gva {
    /// Create a [`Gva`] from a [`u64`].
    ///
    /// # Examples
    ///
    /// ```
    /// # use kdmp_parser::gxa::{Gxa, Gva};
    /// # fn main() {
    /// let gva = Gva::from(0xbaadc0de_deadbeef);
    /// assert_eq!(u64::from(gva), 0xbaadc0de_deadbeef);
    /// # }
    /// ```
    fn from(value: u64) -> Self {
        Gva(value)
    }
}

/// Convert a [`Gva`] into a [`u64`].
impl From<Gva> for u64 {
    /// Create a [`u64`] from a [`Gva`].
    ///
    /// # Examples
    ///
    /// ```
    /// # use kdmp_parser::gxa::{Gxa, Gva};
    /// # fn main() {
    /// let gva = Gva::new(0xbaadc0de_deadbeef);
    /// let gva_u64: u64 = gva.into();
    /// assert_eq!(gva_u64, 0xbaadc0de_deadbeef);
    /// assert_eq!(u64::from(gva), 0xbaadc0de_deadbeef);
    /// # }
    /// ```
    fn from(value: Gva) -> Self {
        value.0
    }
}

/// Convert a [`&Gva`][Gva] into a [`u64`].
impl From<&Gva> for u64 {
    /// Create a [`u64`] from a [&Gpa][`Gpa`].
    ///
    /// # Examples
    ///
    /// ```
    /// # use kdmp_parser::gxa::{Gxa, Gpa};
    /// # fn main() {
    /// let gva = Gpa::new(0xbaadc0de_deadbeef);
    /// let gva_p = &gva;
    /// let gva_u64: u64 = gva_p.into();
    /// assert_eq!(gva_u64, 0xbaadc0de_deadbeef);
    /// assert_eq!(u64::from(gva_p), 0xbaadc0de_deadbeef);
    /// # }
    /// ```
    fn from(value: &Gva) -> Self {
        value.0
    }
}

/// Format [`Gva`] as a string.
impl Display for Gva {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Gva:{:#x}", self.0)
    }
}
