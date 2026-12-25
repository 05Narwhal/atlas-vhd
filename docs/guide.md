## VHD images

A `.vhd` file ends in a 512-byte footer. There are three kinds, and [`vhd::open`] reads all of them.

| Kind | What the file holds |
|---|---|
| Fixed | the disk, byte for byte, then the footer |
| Dynamic | blocks that were written, found through a block table |
| Differencing | blocks that differ from a parent disk |

```rust,no_run
use std::path::Path;

use atlas_fs_core::io::block::BlockSource;

# fn main() -> Result<(), atlas_fs_core::error::Error> {
let disk = atlas_vhd::vhd::open(Path::new("disk.vhd"))?;
println!("{} bytes of disk", disk.len());
# Ok(())
# }
```

In a dynamic disk, sectors that were never written read as zeros. The footer and header checksums are verified. When the footer at the end is damaged, the copy at the start of a dynamic disk is used.

Refused: disk types other than these three, format versions other than 1.x, a block size above 256 MiB and a block table above 64 MiB. A footer that some old tools wrote one byte short is not handled.

To open an image from something other than a file, use [`vhd::VhdSource::new`].

## VHDX images

`.vhdx` is the newer Hyper-V format: two headers, two region tables, a metadata region and a block table. [`vhdx::open`] reads fixed, dynamic and differencing disks of up to 64 TiB, with 512 or 4096 byte sectors. Header and region table checksums are verified.

```rust,no_run
use std::path::Path;
use std::sync::Arc;

use atlas_fs_core::io::block::BlockSource;
use atlas_fs_core::io::file::FileSource;
use atlas_vhd::vhdx::VhdxSource;

# fn main() -> Result<(), atlas_fs_core::error::Error> {
let file = Arc::new(FileSource::open(Path::new("disk.vhdx"))?);
let disk = VhdxSource::new(file, None)?;
if disk.has_log() {
    println!("this disk was not closed cleanly; the log is not replayed");
}
println!("{} bytes of disk", disk.len());
# Ok(())
# }
```

### The log is not replayed

A VHDX file may have a log of metadata updates that did not reach their place, usually after a crash. This reader never applies it: the disk reads as the file stands. For a cleanly closed disk that is the same. [`vhdx::VhdxSource::has_log`] says when the file names a log, so a program can warn.

A required region or metadata item that the reader does not know makes the image `Unsupported`.

## Differencing disks

A differencing disk holds only its changes. `open` finds the parent by the paths stored in the child and reads unchanged sectors from it.

- VHD: the relative path, then the absolute path, then the parent name in the header.
- VHDX: `relative_path`, `volume_path`, then `absolute_win32_path`.
- Relative paths start at the child's folder.
- A chain of more than 8 disks is refused, which also stops a loop.
- A path that leads to a device, or to a network share other than the one the image is on, is not followed. Neither is an automounted `/net` folder.

The parent is **not** checked against the child: unique ids and timestamps are not compared. A wrong file with the right name gives wrong data.

If you find the parent yourself, pass it to `new`:

```rust,no_run
use std::path::Path;
use std::sync::Arc;

use atlas_fs_core::io::file::FileSource;
use atlas_vhd::vhd::{self, VhdSource};

# fn main() -> Result<(), atlas_fs_core::error::Error> {
let parent = vhd::open(Path::new("elsewhere/base.vhd"))?;
let child = Arc::new(FileSource::open(Path::new("child.vhd"))?);
let disk = VhdSource::new(child, Some(parent))?;
# Ok(())
# }
```

## Writing a fixed VHD

Only a fixed VHD can be written. [`vhd::VhdTarget`] is a [`BlockTarget`](atlas_fs_core::io::block::BlockTarget) over the data area. The footer is never reached or rewritten, so a write past the end of the disk fails and changes nothing.

```rust,no_run
use std::path::Path;
use std::sync::Arc;

use atlas_fs_core::io::block::BlockTarget;
use atlas_fs_core::io::file::FileTarget;
use atlas_vhd::vhd::VhdTarget;

# fn main() -> Result<(), atlas_fs_core::error::Error> {
let file = Arc::new(FileTarget::open(Path::new("fixed.vhd"))?);
let disk = VhdTarget::new(file)?;
disk.write_at(0, b"changed")?;
disk.flush()?;
# Ok(())
# }
```

Writes go straight into the file, with no journal, as on a real disk. [`vhd::VhdTarget::check`] says whether a file can be written without opening it for writing.

Dynamic and differencing VHDs are refused with `ReadOnly`. VHDX cannot be written. The crate does not create images.

## Safety and limits

- **No `unsafe`.** The crate forbids it.
- **On-disk bytes are hostile.** Every offset, size and table entry is checked before use. Damage is an error, never a panic.
- **Testing.** Fixed and dynamic VHDs made by `qemu-img`, with a FAT volume inside, have been compared with the original data. Differencing disks and VHDX are tested on images built by the crate's own tests only.
- **Fuzzed.** `cargo-fuzz` targets in `fuzz/` run both parsers on arbitrary bytes.

[`CAPABILITIES`] is the same information as data.
