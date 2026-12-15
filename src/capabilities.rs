// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.
//! What this crate can do, as data (Y5 A1). The README table is generated from it;
//! `tests/capabilities.rs` fails when the two drift apart.

use atlas_fs_core::capability::{Capabilities, Cell, Feature as F, Kind, Level as L};

const VHD_READ: &[Cell] = &[
    Cell::new(F::Browse, L::GeneratedImages).proof("doc:tools/y5/diff-check.sh").note("fixed and dynamic made by qemu-img, a FAT volume inside; differencing is read, not differentially checked"),
    Cell::new(F::DynamicImage, L::GeneratedImages).proof("doc:tools/y5/diff-check.sh"),
];

const VHD_WRITE: &[Cell] = &[Cell::new(F::Overwrite, L::Partial)
    .note("fixed VHD through the raw path; dynamic and differencing images are read-only")];

/// What this crate reads and writes, per feature, and how each is known.
pub const CAPABILITIES: &[Capabilities] =
    &[
        Capabilities::new("vhd", "VHD and VHDX", Kind::Image, VHD_READ, VHD_WRITE)
            .crate_name("atlas-vhd"),
    ];
