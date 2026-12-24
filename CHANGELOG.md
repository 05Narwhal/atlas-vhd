# Changelog

## 26.2.0-a

- Security: a parent or backing path named inside an image is not followed to a network share, a device or another computer's automounted folder.
- The crate says what it can do, as data; the README table is generated from it.
- Depends on the 26.2.0-a atlas crates.

## 26.1.1-a

- Version moves to 26.1.1-a with the rest of the atlas crates (no licence change: MIT OR Apache-2.0).
- New: `vhd::VhdTarget`: a writable target for fixed VHDs (the footer is out of reach).

## 26.0.2-a

Crate metadata: the documentation link now points to https://disk-atlas.julianloy.com/docs and the homepage field is removed. No code changes.

## 26.0.1-a

- Initial release, extracted from Disk Atlas.
