// SPDX-License-Identifier: MIT OR Apache-2.0
//! Verify and load the same bytes (ADR-0001 rev 4 §2, test "plugin TOCTOU": a file swapped after hashing is never
//! loaded).
//!
//! A plugin file is opened once by descriptor (`O_NOFOLLOW`, regular files only), copied into a `memfd`, sealed
//! against every write, shrink and grow (`F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`, [CONFIRMED V27]),
//! and only then hashed: the digest is of the sealed bytes, which can no longer change. The loader `dlopen`s the
//! sealed descriptor through `/proc/self/fd/N` ([ASSUMED] for glibc and musl; this crate's tests prove it on glibc),
//! so the bytes that were hashed are the bytes that are mapped. The worker child receives the descriptor itself
//! (`SCM_RIGHTS`), checks the seals and hashes again before loading. A restart reuses the same sealed image, so a
//! file replaced on disk after start is never loaded.
//!
//! Linux only. Windows (share mode deny write/delete, hash through the handle, `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR`) is
//! not implemented yet (see the crate docs).
#![allow(unsafe_code)]

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

/// Largest plugin or dependency image [INVENTED].
pub const MAX_IMAGE: u64 = 256 * 1024 * 1024;

/// `MFD_EXEC` (Linux 6.3+): an executable memfd where `vm.memfd_noexec` would otherwise default to no-exec.
const MFD_EXEC: libc::c_uint = 0x0010;

/// The seals every image carries.
pub const SEALS: libc::c_int =
    libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;

/// Why an image was refused.
#[derive(Debug)]
pub enum ImageError {
    /// Opening, copying, sealing or reading failed.
    Io(io::Error),
    /// Not a regular file (a directory, device, FIFO or socket).
    NotRegular,
    /// Larger than [`MAX_IMAGE`].
    TooLarge(u64),
    /// A received descriptor lacks the seals (the worker refuses it).
    NotSealed(i32),
    /// The sealed bytes do not hash to the pinned digest.
    HashMismatch {
        /// The pinned SHA-256.
        expected: [u8; 32],
        /// The SHA-256 of the sealed bytes.
        actual: [u8; 32],
    },
}

impl core::fmt::Display for ImageError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ImageError::Io(e) => write!(f, "i/o: {e}"),
            ImageError::NotRegular => f.write_str("not a regular file"),
            ImageError::TooLarge(n) => write!(f, "{n} bytes is over the {MAX_IMAGE}-byte cap"),
            ImageError::NotSealed(s) => write!(f, "descriptor is not sealed (seals {s:#x})"),
            ImageError::HashMismatch { expected, actual } => write!(
                f,
                "SHA-256 mismatch: pinned {}, sealed image {}",
                hex(expected),
                hex(actual)
            ),
        }
    }
}

impl std::error::Error for ImageError {}

impl From<io::Error> for ImageError {
    fn from(e: io::Error) -> Self {
        ImageError::Io(e)
    }
}

/// Lower-case hex of a digest.
pub fn hex(d: &[u8]) -> String {
    use core::fmt::Write as _;
    let mut s = String::with_capacity(d.len().saturating_mul(2));
    for b in d {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Parses 64 hex digits (an optional `sha256:` prefix is accepted).
pub fn parse_sha256(s: &str) -> Option<[u8; 32]> {
    let s = s.strip_prefix("sha256:").unwrap_or(s);
    if s.len() != 64 || !s.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        let pair = s.get(i.checked_mul(2)?..i.checked_mul(2)?.checked_add(2)?)?;
        *o = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}

/// A sealed, hashed, immutable plugin image.
#[derive(Debug)]
pub struct SealedImage {
    fd: OwnedFd,
    len: u64,
    sha256: [u8; 32],
}

fn memfd(name: &str) -> io::Result<OwnedFd> {
    let mut cname: Vec<u8> = b"vn-plugin:".to_vec();
    cname.extend(name.bytes().filter(|b| b.is_ascii_graphic()).take(200));
    cname.push(0);
    let flags = libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING;
    // SAFETY: `cname` is NUL-terminated and outlives the call; memfd_create only reads it.
    let mut fd = unsafe { libc::memfd_create(cname.as_ptr().cast(), flags | MFD_EXEC) };
    if fd < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL) {
        // Kernels before 6.3 do not know MFD_EXEC; their memfds are executable anyway.
        // SAFETY: as above.
        fd = unsafe { libc::memfd_create(cname.as_ptr().cast(), flags) };
    }
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh descriptor this function owns exclusively.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn seals_of(fd: BorrowedFd<'_>) -> io::Result<libc::c_int> {
    // SAFETY: F_GET_SEALS takes no argument and only queries the descriptor.
    let s = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GET_SEALS) };
    if s < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(s)
    }
}

fn hash_fd(file: &File, len: u64) -> io::Result<[u8; 32]> {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut off = 0u64;
    while off < len {
        let n = file.read_at(&mut buf, off)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "image shorter than its size",
            ));
        }
        h.update(buf.get(..n).unwrap_or_default());
        off = off.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&h.finalize());
    Ok(out)
}

impl SealedImage {
    /// Opens `path` by descriptor, copies it into a sealed memfd named after `name`, and hashes the sealed bytes.
    pub fn open(path: &Path, name: &str) -> Result<SealedImage, ImageError> {
        let src = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        let meta = src.metadata()?;
        if !meta.is_file() {
            return Err(ImageError::NotRegular);
        }
        if meta.len() > MAX_IMAGE {
            return Err(ImageError::TooLarge(meta.len()));
        }
        let fd = memfd(name)?;
        let mut dst = File::from(fd);
        let copied = io::copy(&mut (&src).take(MAX_IMAGE.saturating_add(1)), &mut dst)?;
        if copied > MAX_IMAGE {
            return Err(ImageError::TooLarge(copied));
        }
        dst.flush()?;
        let fd = OwnedFd::from(dst);
        // SAFETY: F_ADD_SEALS takes an int seal mask; the descriptor is our own memfd with no writable mapping.
        let r = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_ADD_SEALS, SEALS) };
        if r < 0 {
            return Err(ImageError::Io(io::Error::last_os_error()));
        }
        Self::from_sealed(fd)
    }

    /// Adopts a descriptor received from the host: refuses it unless it carries every seal, then hashes it.
    pub fn from_sealed(fd: OwnedFd) -> Result<SealedImage, ImageError> {
        let seals = seals_of(fd.as_fd())?;
        if seals & SEALS != SEALS {
            return Err(ImageError::NotSealed(seals));
        }
        let file = File::from(fd);
        let len = file.metadata()?.len();
        if len > MAX_IMAGE {
            return Err(ImageError::TooLarge(len));
        }
        let sha256 = hash_fd(&file, len)?;
        Ok(SealedImage {
            fd: OwnedFd::from(file),
            len,
            sha256,
        })
    }

    /// Refuses the image unless its sealed bytes hash to `expected`.
    pub fn verify(&self, expected: &[u8; 32]) -> Result<(), ImageError> {
        if &self.sha256 == expected {
            Ok(())
        } else {
            Err(ImageError::HashMismatch {
                expected: *expected,
                actual: self.sha256,
            })
        }
    }

    /// The SHA-256 of the sealed bytes.
    pub fn sha256(&self) -> [u8; 32] {
        self.sha256
    }

    /// Size in bytes.
    pub fn len(&self) -> u64 {
        self.len
    }

    /// True for an empty image.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The sealed descriptor.
    pub fn fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    /// A second descriptor for the same sealed file (sent to a worker; the seals travel with the file).
    pub fn dup(&self) -> io::Result<OwnedFd> {
        self.fd.try_clone()
    }

    /// `/proc/self/fd/N`: the path `dlopen` reads the sealed bytes through.
    pub fn proc_path(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.fd.as_raw_fd()))
    }
}

/// A loaded shared object (never unloaded: plugins live as long as their process).
///
/// It owns the sealed descriptor it was loaded from, which is never closed: glibc remembers a loaded object by the
/// name it was opened under (`/proc/self/fd/N`) and answers a later `dlopen` of the same name with the object it
/// already has. If descriptor `N` were closed and reused by the next plugin's image, that `dlopen` would silently
/// return the earlier plugin. Keeping `N` open for the life of the process makes every name unique.
#[derive(Debug)]
pub struct Library {
    handle: *mut libc::c_void,
    fd: libc::c_int,
}

// SAFETY: a dlopen handle is a process-wide token; dlsym is thread-safe (POSIX) and the handle is never closed.
unsafe impl Send for Library {}
// SAFETY: as above.
unsafe impl Sync for Library {}

fn dl_error() -> String {
    // SAFETY: dlerror returns null or a thread-local NUL-terminated string valid until the next dl* call here.
    let e = unsafe { libc::dlerror() };
    if e.is_null() {
        return "unknown dlopen error".to_string();
    }
    // SAFETY: non-null, NUL-terminated (see above), read before any other dl* call.
    let s = unsafe { std::ffi::CStr::from_ptr(e) };
    s.to_string_lossy().chars().take(512).collect()
}

impl Library {
    /// `dlopen`s a sealed image through its `/proc/self/fd/N` path. `global` exposes its symbols to later loads
    /// (dependencies, [ASSUMED] RES-13: the loader then satisfies `DT_NEEDED` by soname). On success the image's
    /// descriptor is kept open for the life of the process (see [`Library`]); on failure the image is dropped.
    ///
    /// # Safety
    /// Loading runs the image's initialisers: the caller accepts the image's code into this process.
    pub unsafe fn load(image: SealedImage, global: bool) -> Result<Library, String> {
        let path = format!("/proc/self/fd/{}\0", image.fd.as_raw_fd());
        let mode = libc::RTLD_NOW
            | if global {
                libc::RTLD_GLOBAL
            } else {
                libc::RTLD_LOCAL
            };
        // SAFETY: `path` is NUL-terminated; the caller accepted running the image's initialisers.
        let handle = unsafe { libc::dlopen(path.as_ptr().cast(), mode) };
        if handle.is_null() {
            return Err(dl_error());
        }
        // Never closed (see the type docs): the name `/proc/self/fd/N` stays unique to this object.
        let fd = std::os::fd::IntoRawFd::into_raw_fd(image.fd);
        Ok(Library { handle, fd })
    }

    /// The descriptor the library was loaded from (open for the life of the process).
    pub fn fd(&self) -> libc::c_int {
        self.fd
    }

    /// The address of `symbol` (NUL-terminated), if exported.
    pub fn symbol(&self, symbol: &[u8]) -> Option<*mut libc::c_void> {
        if symbol.last() != Some(&0) {
            return None;
        }
        // SAFETY: a live handle and a NUL-terminated name.
        let p = unsafe { libc::dlsym(self.handle, symbol.as_ptr().cast()) };
        (!p.is_null()).then_some(p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_image_hashes_the_sealed_bytes_and_refuses_writes() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("lib.so");
        std::fs::write(&p, b"not really an ELF").unwrap();
        let img = SealedImage::open(&p, "t").unwrap();
        let want: [u8; 32] = Sha256::digest(b"not really an ELF").into();
        assert_eq!(img.sha256(), want);
        img.verify(&want).unwrap();
        assert!(matches!(
            img.verify(&[0; 32]),
            Err(ImageError::HashMismatch { .. })
        ));
        // The sealed copy refuses writes, and changing the file on disk changes nothing.
        let mut f = File::from(img.dup().unwrap());
        assert!(f.write_all(b"x").is_err());
        std::fs::write(&p, b"swapped").unwrap();
        let again = SealedImage::from_sealed(img.dup().unwrap()).unwrap();
        assert_eq!(again.sha256(), want);
        assert_eq!(again.len(), 17);
    }

    #[test]
    fn unsealed_descriptors_symlinks_and_directories_are_refused() {
        let fd = memfd("x").unwrap();
        assert!(matches!(
            SealedImage::from_sealed(fd),
            Err(ImageError::NotSealed(_))
        ));
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            SealedImage::open(dir.path(), "d"),
            Err(ImageError::Io(_) | ImageError::NotRegular)
        ));
        let target = dir.path().join("real.so");
        std::fs::write(&target, b"x").unwrap();
        let link = dir.path().join("link.so");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(matches!(
            SealedImage::open(&link, "l"),
            Err(ImageError::Io(_))
        ));
    }

    #[test]
    fn sha256_text_round_trips() {
        let d = [0xAB; 32];
        assert_eq!(parse_sha256(&hex(&d)), Some(d));
        assert_eq!(parse_sha256(&format!("sha256:{}", hex(&d))), Some(d));
        assert_eq!(parse_sha256("abc"), None);
        assert_eq!(parse_sha256(&"g".repeat(64)), None);
    }
}
