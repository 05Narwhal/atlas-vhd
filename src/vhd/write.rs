// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Writing a fixed VHD (Y3 F2).
//!
//! A fixed disk is the bytes before its footer, so writing it is writing the
//! file at the same offsets, as long as the footer is never touched.
//! [`VhdTarget`] exposes exactly the `current size` bytes of the data area:
//! a write that reaches the footer (or anything past the disk) fails with
//! `OutOfBounds` and writes nothing. The footer is checked on open (cookie,
//! checksum, version, disk type) and never rewritten, so its checksum and
//! the unique id stay as the creating tool wrote them.
//!
//! Dynamic and differencing disks stay read-only: a write there would have
//! to allocate blocks and rewrite the block allocation table.

use std::sync::Arc;

use atlas_fs_core::error::{CorruptKind, Error, Result};
use atlas_fs_core::io::block::{BlockSource, BlockTarget, WritableSlice};

use super::{DiskType, FOOTER, FOOTER_LEN, SECTOR, corrupt, read_layout};

/// The data area of a fixed VHD, readable and writable. Offsets start at 0
/// at the first byte of the disk.
pub struct VhdTarget {
    data: WritableSlice,
}

impl std::fmt::Debug for VhdTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VhdTarget")
            .field("len", &self.data.len())
            .finish_non_exhaustive()
    }
}

impl VhdTarget {
    /// Checks the footer of the VHD stored in `file` and returns its data
    /// area as a target.
    ///
    /// Fails with [`Error::ReadOnly`] for a dynamic or differencing disk,
    /// [`Error::Corrupt`] for a damaged footer, a footer only at the start of
    /// the file, a size that is not a whole number of sectors or a size
    /// larger than the data in the file, and [`Error::Unsupported`] for
    /// versions and disk types this crate does not read.
    pub fn new(file: Arc<dyn BlockTarget>) -> Result<Self> {
        let len = Self::check(&*file)?;
        Ok(Self {
            data: WritableSlice::new(file, 0, len)?,
        })
    }

    /// Reads `file` (a VHD opened read-only) and returns the length of the
    /// disk [`VhdTarget::new`] would expose, or its refusal. Opens nothing
    /// for writing, so an app can ask before it takes a write handle.
    pub fn check(file: &dyn BlockSource) -> Result<u64> {
        let layout = read_layout(file)?;
        match layout.footer.disk_type {
            DiskType::Fixed => {}
            DiskType::Dynamic | DiskType::Differencing => {
                return Err(Error::ReadOnly {
                    reason: "only a fixed VHD can be written; dynamic and differencing disks are read-only"
                        .into(),
                });
            }
        }
        if !layout.at_end {
            return Err(corrupt(
                FOOTER,
                0,
                CorruptKind::Other("fixed VHD without a footer at the end of the file"),
            ));
        }
        let len = layout.footer.current_size;
        let data_len = file.len().saturating_sub(FOOTER_LEN as u64);
        if len > data_len {
            return Err(corrupt(
                FOOTER,
                48,
                CorruptKind::OutOfRange {
                    field: "current size",
                    value: len,
                    limit_name: "data in file",
                    limit: data_len,
                },
            ));
        }
        if len == 0 || len % SECTOR != 0 {
            return Err(corrupt(
                FOOTER,
                48,
                CorruptKind::InvalidValue {
                    field: "current size",
                    value: len,
                },
            ));
        }
        Ok(len)
    }
}

impl BlockSource for VhdTarget {
    fn len(&self) -> u64 {
        self.data.len()
    }

    fn sector_size(&self) -> u32 {
        self.data.sector_size()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.data.read_at(offset, buf)
    }

    fn read_bulk(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.data.read_bulk(offset, buf)
    }
}

impl BlockTarget for VhdTarget {
    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        self.data.write_at(offset, buf)
    }

    fn flush(&self) -> Result<()> {
        self.data.flush()
    }
}

#[cfg(test)]
mod tests {
    use atlas_fs_core::io::block::MemTarget;

    use super::*;
    use crate::vhd::tests::{build_dynamic, build_fixed};

    fn target(bytes: Vec<u8>) -> Result<VhdTarget> {
        VhdTarget::new(Arc::new(MemTarget::new(bytes)))
    }

    #[test]
    fn a_fixed_disk_reads_and_writes_its_data_and_never_the_footer() {
        let data: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
        let image = build_fixed(&data);
        let mem = Arc::new(MemTarget::new(image.clone()));
        let vhd = VhdTarget::new(mem.clone()).unwrap();
        assert_eq!(vhd.len(), 4096);
        let mut got = [0u8; 8];
        vhd.read_at(100, &mut got).unwrap();
        assert_eq!(&got[..], &data[100..108]);
        vhd.write_at(4088, b"12345678").unwrap();
        vhd.flush().unwrap();
        // One byte into the footer, and past it: refused, nothing written.
        assert!(vhd.write_at(4089, b"12345678").is_err());
        assert!(vhd.write_at(4096, b"x").is_err());
        assert!(vhd.write_at(u64::MAX, b"x").is_err());
        let mut after = vec![0u8; image.len()];
        mem.read_at(0, &mut after).unwrap();
        assert_eq!(&after[4088..4096], b"12345678");
        assert_eq!(after[..4088], image[..4088]);
        assert_eq!(after[4096..], image[4096..], "the footer changed");
    }

    #[test]
    fn dynamic_and_differencing_disks_are_read_only() {
        for disk_type in [3, 4] {
            let image = build_dynamic(8192, disk_type, &[None, None], "parent.vhd");
            assert!(
                matches!(target(image), Err(Error::ReadOnly { .. })),
                "type {disk_type}"
            );
        }
    }

    #[test]
    fn damaged_or_odd_fixed_disks_are_refused_without_a_panic() {
        let data = vec![7u8; 4096];
        let good = build_fixed(&data);
        // Footer checksum broken.
        let mut bad = good.clone();
        bad[4096 + 10] ^= 1;
        assert!(target(bad).is_err());
        // No footer at all, and a file shorter than a footer.
        assert!(target(vec![0u8; 4096]).is_err());
        assert!(target(vec![0u8; 100]).is_err());
        assert!(target(Vec::new()).is_err());
        // The footer only at the start of the file (the dynamic layout).
        let mut front = good[4096..].to_vec();
        front.extend_from_slice(&data);
        assert!(target(front).is_err());
        // A size larger than the data, a size of 0 and one off a sector.
        for size in [8192u64, 0, 4095] {
            let mut image = data.clone();
            let mut footer = good[4096..].to_vec();
            footer[40..48].copy_from_slice(&size.to_be_bytes());
            footer[48..56].copy_from_slice(&size.to_be_bytes());
            footer[64..68].fill(0);
            let sum = !footer
                .iter()
                .fold(0u32, |s, b| s.wrapping_add(u32::from(*b)));
            footer[64..68].copy_from_slice(&sum.to_be_bytes());
            image.extend_from_slice(&footer);
            assert!(target(image).is_err(), "size {size}");
        }
    }
}
