//! Zero-copy payload access via `mmap(2)` / `MapViewOfFile` — lazy loading
//! for large payloads.
//!
//! Cold start previously heap-allocated the entire compressed payload before
//! hashing and decompressing it. For multi-GB AI model payloads that meant a
//! multi-GB RSS spike on every first run. Mapping the payload range of the
//! running image instead keeps those pages in kernel page cache: reads are
//! zero-copy and the kernel can evict clean pages under memory pressure.
//!
//! Falls back to a plain heap read when mapping is unavailable, or when
//! `ERE_NO_MMAP=1` is set in the launcher's environment.

use std::fs::File;
use std::io::{self, Read, Seek};
use std::ops::Deref;
#[cfg(unix)]
use std::os::unix::io::AsRawFd;

#[cfg(windows)]
mod ffi {
    type Handle = *mut core::ffi::c_void;

    extern "system" {
        pub fn CreateFileMappingW(
            h_file: Handle,
            lp_attributes: Handle,
            fl_protect: u32,
            dw_maximum_size_high: u32,
            dw_maximum_size_low: u32,
            lp_name: *const u16,
        ) -> Handle;
        pub fn MapViewOfFile(
            h_file_mapping_object: Handle,
            dw_desired_access: u32,
            dw_file_offset_high: u32,
            dw_file_offset_low: u32,
            dw_number_of_bytes_to_map: usize,
        ) -> Handle;
        pub fn UnmapViewOfFile(lp_base_address: Handle) -> i32;
        pub fn CloseHandle(h_object: Handle) -> i32;
    }
}

/// Payload bytes backed by an anonymous heap buffer or an mmap window.
///
/// Dereferences to `&[u8]` so call sites stay byte-source agnostic.
pub enum PayloadBuf {
    Heap(Vec<u8>),
    Mapped(MappedRange),
}

impl Deref for PayloadBuf {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            PayloadBuf::Heap(v) => v,
            PayloadBuf::Mapped(m) => m,
        }
    }
}

impl AsRef<[u8]> for PayloadBuf {
    fn as_ref(&self) -> &[u8] {
        self
    }
}

/// An active read-only file mapping; unmapped exactly once on drop.
#[cfg(unix)]
pub struct MappedRange {
    /// Mapping base plus the sub-page delta: `mmap` needs a page-aligned
    /// offset, so the requested offset is rounded down and `ptr` skips the
    /// leading bytes of the first page.
    ptr: *mut u8,
    len: usize,
    /// Base address returned by a successful `mmap` — what `munmap` requires
    /// (not `ptr`); never null, `MAP_FAILED` is checked at creation.
    map_base: *mut core::ffi::c_void,
    /// Length passed to `mmap`: `len` plus the sub-page delta.
    map_len: usize,
    /// Keeps the fd backing the mapping open for the mapping's lifetime;
    /// closing it would be harmless for an existing map, but holding it makes
    /// that invariant local and obvious instead of implicit in the caller.
    _file: File,
}

/// A read-only `MapViewOfFile` window into the payload range.
#[cfg(windows)]
pub struct MappedRange {
    /// View start plus the sub-alignment delta: the requested offset rounded
    /// down to the 64 KiB allocation granularity lives at `view_base`.
    ptr: *mut u8,
    len: usize,
    /// Base address returned by `MapViewOfFile` — what `UnmapViewOfFile`
    /// requires (not `ptr`, which may sit past it inside the first page).
    view_base: *mut core::ffi::c_void,
    /// Section object from `CreateFileMappingW`; closed after unmapping.
    map: *mut core::ffi::c_void,
    /// Keeps the file backing the section open for the mapping's lifetime.
    _file: File,
}

impl Deref for MappedRange {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        // SAFETY: `ptr` points at `len` readable bytes of a live read-only
        // mapping created by `try_mmap` below; no other code mutates or
        // unmaps it during this struct's lifetime (unmapping happens only in
        // Drop).
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }
}

impl Drop for MappedRange {
    #[cfg(unix)]
    fn drop(&mut self) {
        // SAFETY: paired with the successful `mmap` in `try_mmap`; same base
        // and length, called exactly once because `MappedRange` is not Clone.
        unsafe { libc::munmap(self.map_base, self.map_len) };
    }

    #[cfg(windows)]
    fn drop(&mut self) {
        // SAFETY: paired with the successful `MapViewOfFile` in `try_mmap`;
        // `view_base` is the exact address the API returned, unmapped once,
        // then the section handle is closed.
        unsafe {
            ffi::UnmapViewOfFile(self.view_base);
            ffi::CloseHandle(self.map);
        }
    }
}

/// Reads `[offset, offset+len)` from `file`, preferring an mmap window.
pub fn read_payload(file: &File, offset: u64, len: usize) -> io::Result<PayloadBuf> {
    // The range comes from the untrusted footer: reject it before allocating
    // or mapping, like `format::read_at` does.
    let end = offset
        .checked_add(len as u64)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "payload range overflows"))?;
    if end > file.metadata()?.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "payload range exceeds file size",
        ));
    }
    if len == 0 || disabled_by_env() {
        return heap_read(file, offset, len);
    }
    match try_mmap(file, offset, len)? {
        Some(mapped) => Ok(PayloadBuf::Mapped(mapped)),
        None => heap_read(file, offset, len),
    }
}

fn disabled_by_env() -> bool {
    matches!(std::env::var_os("ERE_NO_MMAP"), Some(v) if v == "1")
}

fn heap_read(file: &File, offset: u64, len: usize) -> io::Result<PayloadBuf> {
    let mut buf = vec![0u8; len];
    let mut f = file.try_clone()?;
    f.seek(io::SeekFrom::Start(offset))?;
    f.read_exact(&mut buf)?;
    Ok(PayloadBuf::Heap(buf))
}

#[cfg(unix)]
fn try_mmap(file: &File, offset: u64, len: usize) -> io::Result<Option<MappedRange>> {
    // SAFETY: `sysconf` has no preconditions; it only reads a system value.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let Ok(page) = u64::try_from(page) else {
        return Ok(None);
    };
    if !page.is_power_of_two() {
        return Ok(None);
    }
    let aligned = offset & !(page - 1);
    let delta = (offset - aligned) as usize;
    let Some(map_len) = len.checked_add(delta) else {
        return Ok(None);
    };
    if aligned > libc::off_t::MAX as u64 {
        return Ok(None);
    }
    let owned = file.try_clone()?;
    // SAFETY: `fd` is a valid open file descriptor; `aligned` is a multiple of
    // the page size and `map_len > 0` (the caller guarantees `len > 0`);
    // `read_payload` checked `offset + len` against the file length, so the
    // whole window is backed by the file. `PROT_READ | MAP_PRIVATE` never
    // modifies the file. A failed syscall returns MAP_FAILED, handled below.
    let map = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            map_len,
            libc::PROT_READ,
            libc::MAP_PRIVATE,
            file.as_raw_fd(),
            aligned as libc::off_t,
        )
    };
    if map == libc::MAP_FAILED {
        return Ok(None);
    }
    Ok(Some(MappedRange {
        // SAFETY: `delta < page <= map_len`, so the adjusted pointer stays
        // inside the mapped window of `map_len` bytes.
        ptr: unsafe { map.cast::<u8>().add(delta) },
        len,
        map_base: map,
        map_len,
        _file: owned,
    }))
}

#[cfg(windows)]
fn try_mmap(file: &File, offset: u64, len: usize) -> io::Result<Option<MappedRange>> {
    use std::os::windows::io::AsRawHandle;

    const PAGE_READONLY: u32 = 0x0000_0002;
    const FILE_MAP_READ: u32 = 0x0000_0004;
    /// MapViewOfFile offsets must be a multiple of the system allocation
    /// granularity (always 64 KiB on supported Windows versions).
    const GRANULARITY_MASK: u64 = 0xFFFF;

    let total = len
        .checked_add((offset & GRANULARITY_MASK) as usize)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "payload range overflows"))?;
    let owned = file.try_clone()?;

    // SAFETY: `handle` is a valid open file handle held alive by `owned`;
    // PAGE_READONLY creates a read-only section covering the whole file
    // (zero sizes). Failure returns null, handled below.
    let map = unsafe {
        ffi::CreateFileMappingW(
            file.as_raw_handle(),
            std::ptr::null_mut(),
            PAGE_READONLY,
            0,
            0,
            std::ptr::null(),
        )
    };
    if map.is_null() {
        return Ok(None);
    }

    let aligned = offset & !GRANULARITY_MASK;
    // SAFETY: `[aligned, aligned+total)` lies within the file because the
    // caller validated `offset+len` against the file length; FILE_MAP_READ
    // maps it without copy-on-write access. Failure returns null, handled
    // below together with closing the section handle.
    let view = unsafe {
        ffi::MapViewOfFile(
            map,
            FILE_MAP_READ,
            (aligned >> 32) as u32,
            aligned as u32,
            total,
        )
    };
    if view.is_null() {
        // SAFETY: `map` came from a successful CreateFileMappingW above.
        unsafe { ffi::CloseHandle(map) };
        return Ok(None);
    }

    Ok(Some(MappedRange {
        // SAFETY: `delta <= GRANULARITY_MASK < total`, so the adjusted base
        // stays within the mapped window of `total` bytes.
        ptr: unsafe { view.cast::<u8>().add((offset - aligned) as usize) },
        len,
        view_base: view,
        map,
        _file: owned,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn temp_file(contents: &[u8]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let mut f = File::create(dir.path().join("bin")).unwrap();
        f.write_all(contents).unwrap();
        dir
    }

    #[test]
    fn mmap_reads_expected_range() {
        let payload: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        let dir = temp_file(&payload);
        let f = File::open(dir.path().join("bin")).unwrap();

        let buf = read_payload(&f, 4096, 50_000).unwrap();
        assert_eq!(&buf[..], &payload[4096..4096 + 50_000]);
    }

    #[test]
    fn env_kill_switch_forces_heap_path() {
        let dir = temp_file(b"hello-lazy-world");
        let f = File::open(dir.path().join("bin")).unwrap();
        std::env::set_var("ERE_NO_MMAP", "1");
        let buf = read_payload(&f, 6, 5).unwrap();
        std::env::remove_var("ERE_NO_MMAP");
        assert!(matches!(buf, PayloadBuf::Heap(_)));
        assert_eq!(&buf[..], b"lazy-");
    }

    #[test]
    fn zero_length_reads_fall_back_to_heap() {
        let dir = temp_file(b"abc");
        let f = File::open(dir.path().join("bin")).unwrap();
        let buf = read_payload(&f, 0, 0).unwrap();
        assert_eq!(&buf[..], b"");
    }

    #[test]
    fn mapped_and_heap_views_agree() {
        let payload = vec![7u8; 65_536];
        let dir = temp_file(&payload);
        let f = File::open(dir.path().join("bin")).unwrap();
        let m = read_payload(&f, 1, 60_000).unwrap();
        std::env::set_var("ERE_NO_MMAP", "1");
        let h = read_payload(&f, 1, 60_000).unwrap();
        std::env::remove_var("ERE_NO_MMAP");
        assert_eq!(&m[..], &h[..]);
    }

    /// Offsets not aligned to any OS mapping granularity must yield the same
    /// bytes as the heap path (exercises the Windows view-base adjustment).
    #[test]
    fn unaligned_offsets_match_heap_path() {
        let payload: Vec<u8> = (0..200_000u32).map(|i| (i % 253) as u8).collect();
        let dir = temp_file(&payload);
        let f = File::open(dir.path().join("bin")).unwrap();
        for offset in [65_535u64, 65_537, 131_072, 131_073] {
            let m = read_payload(&f, offset, 10_000).unwrap();
            std::env::set_var("ERE_NO_MMAP", "1");
            let h = read_payload(&f, offset, 10_000).unwrap();
            std::env::remove_var("ERE_NO_MMAP");
            assert_eq!(&m[..], &h[..], "offset {offset}");
        }
    }

    /// Real artifacts put the payload right after the stub, which is never
    /// page-aligned: those offsets must still take the mapped path.
    #[cfg(unix)]
    #[test]
    fn unaligned_offsets_are_mapped_on_unix() {
        let payload: Vec<u8> = (0..200_000u32).map(|i| (i % 249) as u8).collect();
        let dir = temp_file(&payload);
        let f = File::open(dir.path().join("bin")).unwrap();
        for offset in [1u64, 4097, 65_537, 123_457] {
            let m = read_payload(&f, offset, 10_000).unwrap();
            assert!(matches!(m, PayloadBuf::Mapped(_)), "offset {offset}");
            let start = offset as usize;
            assert_eq!(&m[..], &payload[start..start + 10_000], "offset {offset}");
        }
    }

    #[test]
    fn range_past_end_of_file_is_rejected() {
        let dir = temp_file(b"0123456789");
        let f = File::open(dir.path().join("bin")).unwrap();
        assert!(read_payload(&f, 4, 7).is_err());
        assert!(read_payload(&f, u64::MAX, 2).is_err());
        std::env::set_var("ERE_NO_MMAP", "1");
        let heap = read_payload(&f, 4, usize::MAX / 2);
        std::env::remove_var("ERE_NO_MMAP");
        assert!(
            heap.is_err(),
            "heap path must not allocate an untrusted length"
        );
    }
}
