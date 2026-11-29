// Axel '0vercl0k' Souchet - February 25 2024
#![allow(clippy::doc_markdown)]
#![doc = include_str!("../README.md")]
#![allow(clippy::missing_panics_doc, clippy::missing_errors_doc)]
pub mod bits;
pub mod error;
pub mod gxa;
pub mod map;
pub mod parse;
pub mod phys;
pub mod physindex;
pub mod pxe;
pub mod structs;
pub mod virt;
mod virt_utils;

#[allow(unused)]
pub mod version {
    pub const AUTHORS: &str = env!("CARGO_PKG_AUTHORS");
    pub const VERSION: &str = env!("CARGO_PKG_VERSION");
}
