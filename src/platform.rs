//! Everything that talks to Windows directly.

use crate::tree::{Meta, Stream};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, FileTimes, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::{FileExt, FileTimesExt, MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::os::windows::process::CommandExt;
use std::path::{Component, Path, PathBuf, Prefix};
use std::sync::atomic::{AtomicIsize, AtomicU32, AtomicUsize, Ordering::SeqCst};
use std::time::{Duration, SystemTime};
use windows::Wdk::Storage::FileSystem::NtFlushBuffersFileEx;
use windows::Win32::Foundation::{CloseHandle, ERROR_HANDLE_EOF, HANDLE, HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    COLOR_HIGHLIGHT, COLOR_HIGHLIGHTTEXT, COLOR_HOTLIGHT, COLOR_WINDOW, COLOR_WINDOWTEXT, GetSysColor,
};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_KERNEL_OBJECT,
    SetSecurityInfo,
};
use windows::Win32::Security::{
    DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetTokenInformation, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows::Win32::Storage::FileSystem::*;
use windows::Win32::System::DataExchange::*;
use windows::Win32::System::Diagnostics::Debug::{SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SetErrorMode};
use windows::Win32::System::IO::{DeviceIoControl, IO_STATUS_BLOCK};
use windows::Win32::System::Ioctl::*;
use windows::Win32::System::LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories};
use windows::Win32::System::Memory::{
    GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE,
    VirtualAlloc, VirtualFree, VirtualLock,
};
use windows::Win32::System::Power::{ES_CONTINUOUS, ES_SYSTEM_REQUIRED, SetThreadExecutionState};
use windows::Win32::System::Registry::*;
use windows::Win32::System::RemoteDesktop::*;
use windows::Win32::System::Shutdown::{ShutdownBlockReasonCreate, ShutdownBlockReasonDestroy};
use windows::Win32::System::SystemInformation::GetTickCount;
use windows::Win32::System::SystemServices::PROCESS_MITIGATION_IMAGE_LOAD_POLICY;
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcessToken, ProcessImageLoadPolicy, SetProcessMitigationPolicy,
};
use windows::Win32::UI::Accessibility::{HCF_HIGHCONTRASTON, HIGHCONTRASTW};
use windows::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
use windows::Win32::UI::Shell::{
    SHCNE_ASSOCCHANGED, SHCNE_UPDATEITEM, SHCNF_IDLIST, SHCNF_PATHW, SHChangeNotify, ShellExecuteW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CallWindowProcW, GWLP_WNDPROC, GetWindowLongPtrW, SPI_GETHIGHCONTRAST, SW_SHOWNORMAL, SetWindowDisplayAffinity,
    SetWindowLongPtrW, SystemParametersInfoW, WDA_EXCLUDEFROMCAPTURE, WDA_NONE, WM_QUERYENDSESSION, WNDPROC,
};
use windows::core::{PCWSTR, PWSTR};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const DELETE: u32 = 0x0001_0000;
const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const FLUSH_FLAGS_FILE_DATA_ONLY: u32 = 1;
const FLUSH_FLAGS_NO_SYNC: u32 = 2;
const SHARE_READ_DELETE: u32 = 1 | 4;

pub fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain([0]).collect()
}

/// Removes the `\\?\` prefix that canonical paths carry.
pub fn display_path(path: &Path) -> PathBuf {
    let s = path.as_os_str().to_string_lossy();
    if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{unc}"))
    } else if let Some(plain) = s.strip_prefix(r"\\?\") {
        PathBuf::from(plain)
    } else {
        path.to_owned()
    }
}

/// The one true path of an existing file or directory, with every link in it
/// resolved. Unlike `fs::canonicalize`, it also knows RAM disks and other
/// drives that the Windows mount manager has not heard of.
pub fn real_path(path: &Path) -> io::Result<PathBuf> {
    fs::canonicalize(path).or_else(|e| {
        let file = open_any(path).map_err(|_| e)?;
        let mut rest = vec![0u16; 1 << 15];
        // SAFETY: the handle is live and the buffer knows its own length.
        let len =
            unsafe { GetFinalPathNameByHandleW(HANDLE(file.as_raw_handle()), &mut rest, VOLUME_NAME_NONE) } as usize;
        if len == 0 || len >= rest.len() {
            return Err(io::Error::last_os_error());
        }
        let absolute = std::path::absolute(path)?;
        let Some(Component::Prefix(drive)) = absolute.components().next() else { return Ok(absolute) };
        let mut real = match drive.kind() {
            Prefix::Disk(letter) => OsString::from(format!(r"\\?\{}:", char::from(letter))),
            _ => drive.as_os_str().to_owned(),
        };
        real.push(OsString::from_wide(&rest[..len]));
        // A link may lead to another drive, whose letter is not known then.
        let same = identity(&open_any(real.as_ref())?)? == identity(&file)?;
        if same { Ok(real.into()) } else { Err(io::Error::other("it is behind a link to another drive")) }
    })
}

/// Opens a file or directory only to ask about it.
fn open_any(path: &Path) -> io::Result<File> {
    OpenOptions::new().access_mode(0).share_mode(7).custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0).open(path)
}

/// Two handles with the same value refer to the same file.
fn identity(file: &File) -> io::Result<(u32, u32, u32)> {
    let info = information(file)?;
    Ok((info.dwVolumeSerialNumber, info.nFileIndexHigh, info.nFileIndexLow))
}

/// Converts an error so that `raw_os_error` gives the plain Windows code. The
/// built-in conversion keeps the HRESULT form, which matches nothing.
fn win(e: windows::core::Error) -> io::Error {
    let code = e.code().0 as u32;
    io::Error::from_raw_os_error(if code >> 16 == 0x8007 { code & 0xFFFF } else { code } as i32)
}

// --- Files -----------------------------------------------------------------

/// Opens a file for encryption while refusing to share it with writers. Fails
/// if any program has it open in a way that would block replacing it.
pub fn open_exclusive(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .access_mode(GENERIC_READ | DELETE)
        .share_mode(SHARE_READ_DELETE)
        .custom_flags(FILE_FLAG_SEQUENTIAL_SCAN.0)
        .open(path)
}

/// Reads a whole file, unless it is larger than anything Droplock writes. A
/// planted giant must not use up the memory.
pub fn read_limited(path: &Path, max: u64) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    File::open(path)?.take(max + 1).read_to_end(&mut out)?;
    if out.len() as u64 > max {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "the file is far too large"));
    }
    Ok(out)
}

pub fn meta(md: &fs::Metadata) -> Meta {
    Meta::new(md.file_attributes(), md.creation_time(), md.last_write_time())
}

pub fn filetime(ft: u64) -> SystemTime {
    // FILETIME counts 100 ns ticks since 1601.
    const EPOCH_DIFF: u64 = 116_444_736_000_000_000;
    // Windows itself treats FILETIME as signed; larger values are nonsense.
    let ft = ft.min(i64::MAX as u64);
    let ticks = |t: u64| Duration::new(t / 10_000_000, (t % 10_000_000) as u32 * 100);
    if ft >= EPOCH_DIFF {
        SystemTime::UNIX_EPOCH + ticks(ft - EPOCH_DIFF)
    } else {
        SystemTime::UNIX_EPOCH - ticks(EPOCH_DIFF - ft)
    }
}

pub fn now_filetime() -> u64 {
    let since = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
    116_444_736_000_000_000 + since.as_nanos() as u64 / 100
}

/// Restores times and attributes on a file or directory.
pub fn apply_meta(path: &Path, meta: &Meta) -> io::Result<()> {
    let handle = OpenOptions::new()
        .access_mode(FILE_WRITE_ATTRIBUTES.0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
        .open(path)?;
    let mut times = FileTimes::new();
    if meta.modified != 0 {
        times = times.set_modified(filetime(meta.modified));
    }
    if meta.created != 0 {
        times = times.set_created(filetime(meta.created));
    }
    handle.set_times(times)?;
    drop(handle);
    set_attrs(path, meta.attrs)
}

pub fn set_attrs(path: &Path, attrs: u32) -> io::Result<()> {
    let attrs = if attrs == 0 { FILE_ATTRIBUTE_NORMAL.0 } else { attrs };
    // SAFETY: the path is null-terminated and outlives the call.
    unsafe { SetFileAttributesW(PCWSTR(wide(path).as_ptr()), FILE_FLAGS_AND_ATTRIBUTES(attrs)) }.map_err(win)
}

pub fn get_attrs(path: &Path) -> io::Result<u32> {
    fs::symlink_metadata(path).map(|m| m.file_attributes())
}

/// Renames without ever replacing an existing file.
pub fn move_new(from: &Path, to: &Path) -> io::Result<()> {
    move_file(from, to, MOVE_FILE_FLAGS(0))
}

/// Atomically replaces `to` with `from` and waits for the disk.
pub fn move_replace(from: &Path, to: &Path) -> io::Result<()> {
    move_file(from, to, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)
}

fn move_file(from: &Path, to: &Path, flags: MOVE_FILE_FLAGS) -> io::Result<()> {
    let (from, to) = (wide(from), wide(to));
    // SAFETY: both paths are null-terminated and outlive the call.
    unsafe { MoveFileExW(PCWSTR(from.as_ptr()), PCWSTR(to.as_ptr()), flags) }.map_err(win)
}

/// Overwrites a file's contents before it is deleted. This defeats undelete
/// tools on hard disks; SSDs and flash drives may keep old copies internally.
/// `direct` must say whether the file was opened with [`open_to_discard`] so.
pub fn overwrite(file: &File, len: u64, disk: Disk, direct: bool) -> io::Result<()> {
    let len = if direct { len.next_multiple_of(PAGE as u64) } else { len };
    let zeros = Pages::new(len.min(4 * 1024 * 1024) as usize);
    let mut at = 0;
    while at < len {
        let n = (len - at).min(zeros.len() as u64) as usize;
        write_at(file, &zeros[..n], at)?;
        at += n as u64;
    }
    // The file is about to be deleted, so only its contents matter.
    disk.send(file, FLUSH_FLAGS_FILE_DATA_ONLY)
}

fn information(file: &File) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle is valid for the lifetime of `file`.
    unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info) }.map_err(win)?;
    Ok(info)
}

pub fn link_count(file: &File) -> io::Result<u32> {
    information(file).map(|i| i.nNumberOfLinks)
}

/// Opens an original that is about to be moved away, overwritten and deleted,
/// all through this one handle. Nobody else can write to it meanwhile.
pub fn open_to_discard(path: &Path, direct: bool) -> io::Result<File> {
    OpenOptions::new()
        .access_mode(GENERIC_WRITE | DELETE | FILE_READ_ATTRIBUTES.0)
        .share_mode(SHARE_READ_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0 | if direct { FILE_FLAG_NO_BUFFERING.0 } else { 0 })
        .open(path)
}

/// Creates a hidden file that can be renamed and changed through its handle.
pub fn create_movable(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .access_mode(GENERIC_READ | GENERIC_WRITE | DELETE)
        .create_new(true)
        .write(true)
        .attributes(FILE_ATTRIBUTE_HIDDEN.0)
        .open(path)
}

fn set_info<T>(file: &File, class: FILE_INFO_BY_HANDLE_CLASS, info: *const T, size: usize) -> io::Result<()> {
    // SAFETY: callers pass a live structure of the class' type and its size.
    unsafe { SetFileInformationByHandle(HANDLE(file.as_raw_handle()), class, info.cast(), size as u32) }.map_err(win)
}

/// Renames an open file without ever replacing an existing one.
pub fn rename_open(file: &File, to: &Path) -> io::Result<()> {
    let name = wide(to);
    let size = std::mem::offset_of!(FILE_RENAME_INFO, FileName) + size_of_val(&name[..]);
    let mut buf = vec![0u64; size.max(size_of::<FILE_RENAME_INFO>()).div_ceil(8)];
    let info = buf.as_mut_ptr().cast::<FILE_RENAME_INFO>();
    // SAFETY: the buffer is aligned and has room for the structure followed by
    // the whole name. The fields left at zero mean "do not replace".
    unsafe {
        (*info).FileNameLength = ((name.len() - 1) * 2) as u32;
        std::ptr::copy_nonoverlapping(name.as_ptr(), (&raw mut (*info).FileName).cast(), name.len());
    }
    set_info(file, FileRenameInfo, info, size_of_val(&buf[..]))
}

/// Deletes an open file. It is gone when the last handle is closed.
pub fn delete_open(file: &File) -> io::Result<()> {
    let flags = FILE_DISPOSITION_FLAG_DELETE.0
        | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS.0
        | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE.0;
    let info = FILE_DISPOSITION_INFO_EX { Flags: FILE_DISPOSITION_INFO_EX_FLAGS(flags) };
    set_info(file, FileDispositionInfoEx, &info, size_of_val(&info)).or_else(|_| {
        // File systems other than NTFS know only the older way.
        let info = FILE_DISPOSITION_INFO { DeleteFile: true };
        set_info(file, FileDispositionInfo, &info, size_of_val(&info))
    })
}

/// Restores times and attributes of an open file.
pub fn apply_meta_open(file: &File, meta: &Meta) -> io::Result<()> {
    let time = |t: u64| t.min(i64::MAX as u64) as i64; // Zero leaves it as it is.
    let info = FILE_BASIC_INFO {
        CreationTime: time(meta.created),
        LastWriteTime: time(meta.modified),
        FileAttributes: if meta.attrs == 0 { FILE_ATTRIBUTE_NORMAL.0 } else { meta.attrs },
        ..Default::default()
    };
    set_info(file, FileBasicInfo, &info, size_of_val(&info))
}

/// Whether an open file may have alternate data streams. Much cheaper than
/// [`read_streams`], and the answer is no for almost every file.
pub fn may_have_streams(file: &File) -> bool {
    let mut buf = [0u64; 64];
    // SAFETY: the buffer is aligned and passed with its real size.
    let got = unsafe {
        GetFileInformationByHandleEx(
            HANDLE(file.as_raw_handle()),
            FileStreamInfo,
            buf.as_mut_ptr().cast(),
            size_of_val(&buf) as u32,
        )
    };
    // SAFETY: after success the buffer starts with this structure.
    let first = unsafe { &*buf.as_ptr().cast::<FILE_STREAM_INFO>() };
    // The contents themselves are listed as `::$DATA`, which has 7 characters.
    got.is_err() || first.NextEntryOffset != 0 || first.StreamNameLength != 14
}

// --- Fast and safe writing -------------------------------------------------

/// Unbuffered access needs memory and offsets that are multiples of this.
pub const PAGE: usize = 4096;

#[repr(C, align(4096))]
#[derive(Clone, Copy)]
struct Page([u8; PAGE]);

/// Page-aligned memory, erased when dropped.
pub struct Pages(Vec<Page>);

impl Pages {
    pub fn new(len: usize) -> Self {
        Pages(vec![Page([0; PAGE]); len.div_ceil(PAGE)])
    }
}

impl std::ops::Deref for Pages {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        // SAFETY: pages are plain bytes without gaps.
        unsafe { std::slice::from_raw_parts(self.0.as_ptr().cast(), self.0.len() * PAGE) }
    }
}

impl std::ops::DerefMut for Pages {
    fn deref_mut(&mut self) -> &mut [u8] {
        // SAFETY: as above, and any byte is valid.
        unsafe { std::slice::from_raw_parts_mut(self.0.as_mut_ptr().cast(), self.0.len() * PAGE) }
    }
}

impl Drop for Pages {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut **self);
    }
}

/// What the disk below a folder allows.
#[derive(Clone, Copy, Debug)]
pub struct Disk {
    /// Many files can be made durable together. This relies on a journal: a
    /// full flush of a later file also completes everything before it.
    pub together: bool,
    /// Large files are fastest without the Windows cache. On slower disks the
    /// cache saves reading everything again for the check after writing.
    pub direct: bool,
}

impl Disk {
    pub fn of(path: &Path) -> Disk {
        let ntfs = file_system(path).is_ok_and(|fs| fs == "NTFS");
        Disk { together: ntfs, direct: ntfs && bus_type(path).is_ok_and(|b| b == BusTypeNvme) }
    }

    /// Threads for work on many files. Fast disks take many requests at once, and
    /// each thread mostly waits for Windows and the virus scanner. More threads
    /// than this only make hard disks and USB sticks slower.
    pub fn pool(self) -> io::Result<rayon::ThreadPool> {
        let cores = std::thread::available_parallelism().map_or(4, |n| n.get());
        let threads = if self.direct { (2 * cores).clamp(8, 64) } else { cores.min(8) };
        rayon::ThreadPoolBuilder::new().num_threads(threads).build().map_err(io::Error::other)
    }

    /// Sends a file to the disk. If `together` is set, it is certain to be
    /// there only after a full flush (`sync_all`) of a file written later.
    /// Without `together` it is certain at once.
    pub fn settle(self, file: &File) -> io::Result<()> {
        self.send(file, FLUSH_FLAGS_NO_SYNC)
    }

    fn send(self, file: &File, flags: u32) -> io::Result<()> {
        if self.together {
            let mut status = IO_STATUS_BLOCK::default();
            // SAFETY: the handle is live, and this operation has no parameters.
            let result =
                unsafe { NtFlushBuffersFileEx(HANDLE(file.as_raw_handle()), flags, std::ptr::null(), 0, &mut status) };
            if result.is_ok() {
                return Ok(());
            }
        }
        file.sync_all()
    }
}

/// Another handle to the same open file, without a shared position.
pub fn reopen(file: &File, write: bool, direct: bool) -> io::Result<File> {
    let access = if write { GENERIC_WRITE } else { GENERIC_READ };
    let flags = if direct { FILE_FLAG_NO_BUFFERING } else { FILE_FLAG_SEQUENTIAL_SCAN };
    // SAFETY: the handle is live; the new one is owned by the returned file.
    unsafe {
        let handle = ReOpenFile(HANDLE(file.as_raw_handle()), access, FILE_SHARE_MODE(7), flags).map_err(win)?;
        Ok(File::from_raw_handle(handle.0))
    }
}

pub fn write_at(file: &File, mut data: &[u8], mut offset: u64) -> io::Result<()> {
    while !data.is_empty() {
        let n = file.seek_write(data, offset)?;
        if n == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        data = &data[n..];
        offset += n as u64;
    }
    Ok(())
}

/// Reads until `buf` is full or the file ends.
pub fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match file.seek_read(&mut buf[n..], offset + n as u64) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            // At the end of the file, unbuffered reads stop between two
            // blocks. Reading on from there reports one of these errors.
            Err(e) if e.raw_os_error() == Some(38) || e.raw_os_error() == Some(87) && n % PAGE != 0 => break,
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

const MAX_STREAM: u64 = 4 * 1024 * 1024;

/// Reads the alternate data streams of a file.
pub fn read_streams(path: &Path) -> io::Result<Vec<Stream>> {
    let mut data = WIN32_FIND_STREAM_DATA::default();
    let mut out = Vec::new();
    // SAFETY: `data` is the structure FindStreamInfoStandard requires.
    let find =
        unsafe { FindFirstStreamW(PCWSTR(wide(path).as_ptr()), FindStreamInfoStandard, (&raw mut data).cast(), None) };
    // File systems without streams (FAT, exFAT) report an error here.
    let Ok(find) = find else { return Ok(out) };
    let result = loop {
        let len = data.cStreamName.iter().position(|c| *c == 0).unwrap_or(data.cStreamName.len());
        let full = String::from_utf16_lossy(&data.cStreamName[..len]);
        // Names look like `:Zone.Identifier:$DATA`; `::$DATA` is the file itself.
        if let Some(name) = full.strip_prefix(':').and_then(|s| s.strip_suffix(":$DATA"))
            && !name.is_empty()
        {
            if data.StreamSize as u64 > MAX_STREAM {
                break Err(io::Error::other(format!("its hidden data stream \"{name}\" is too large")));
            }
            let mut bytes = Vec::new();
            match File::open(stream_path(path, name)).and_then(|mut f| f.read_to_end(&mut bytes)) {
                Ok(_) => out.push(Stream { name: name.to_owned(), data: bytes }),
                Err(e) => break Err(e),
            }
        }
        // SAFETY: `find` is a live search handle and `data` matches it.
        if let Err(e) = unsafe { FindNextStreamW(find, (&raw mut data).cast()) } {
            break if e.code() == ERROR_HANDLE_EOF.to_hresult() { Ok(()) } else { Err(win(e)) };
        }
    };
    // SAFETY: closed exactly once.
    let _ = unsafe { FindClose(find) };
    result.map(|()| out)
}

pub fn write_stream(path: &Path, stream: &Stream) -> io::Result<()> {
    let mut f = File::create(stream_path(path, &stream.name))?;
    f.write_all(&stream.data)?;
    f.sync_all()
}

fn stream_path(path: &Path, name: &str) -> OsString {
    let mut s = path.as_os_str().to_owned();
    s.push(":");
    s.push(name);
    s
}

// --- Volumes ---------------------------------------------------------------

pub struct Space {
    pub free: u64,
    pub total: u64,
}

pub fn disk_space(dir: &Path) -> io::Result<Space> {
    let mut space = Space { free: 0, total: 0 };
    let mut path = dir.as_os_str().to_owned();
    if !path.to_string_lossy().ends_with('\\') {
        path.push("\\");
    }
    // SAFETY: the out-pointers refer to live u64 values.
    unsafe { GetDiskFreeSpaceExW(PCWSTR(wide(path).as_ptr()), Some(&mut space.free), Some(&mut space.total), None) }
        .map_err(win)?;
    Ok(space)
}

/// The file system's name, such as "NTFS" or "FAT32".
pub fn file_system(path: &Path) -> io::Result<String> {
    let mut name = [0u16; 64];
    let file = open_any(path)?;
    // SAFETY: the handle is live and the buffer knows its own length.
    unsafe { GetVolumeInformationByHandleW(HANDLE(file.as_raw_handle()), None, None, None, None, Some(&mut name)) }
        .map_err(win)?;
    let len = name.iter().position(|c| *c == 0).unwrap_or(0);
    Ok(String::from_utf16_lossy(&name[..len]))
}

/// Free drive letters, starting from the end of the alphabet.
pub fn free_letters() -> Vec<char> {
    // SAFETY: no arguments, no preconditions.
    let used = unsafe { GetLogicalDrives() };
    ('D'..='Z').rev().filter(|c| used & (1 << (*c as u32 - 'A' as u32)) == 0).collect()
}

/// Refuses folders whose encryption would break Windows or the user's account.
pub fn refuse_reason(root: &Path) -> Option<&'static str> {
    let norm = |p: &Path| {
        let p = real_path(p).unwrap_or_else(|_| p.to_owned());
        display_path(&p).to_string_lossy().trim_end_matches('\\').to_lowercase()
    };
    // "C:" alone means the current directory of that drive, hence the slash.
    let var = |name: &str| {
        std::env::var_os(name).map(|mut p| {
            p.push("\\");
            norm(Path::new(&p))
        })
    };
    let root = norm(root);
    let inside =
        |path: &str, dir: &str| path == dir || path.strip_prefix(dir).is_some_and(|rest| rest.starts_with('\\'));
    for name in ["SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"] {
        if var(name).is_some_and(|dir| inside(&root, &dir)) {
            return Some("This folder belongs to Windows or to installed programs.");
        }
    }
    for name in [
        "SystemDrive",
        "SystemRoot",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramData",
        "PUBLIC",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
    ] {
        if var(name).is_some_and(|dir| inside(&dir, &root)) {
            return Some(
                "Windows or your user account needs files in this folder to work. Choose a folder inside it instead.",
            );
        }
    }
    None
}

// --- Protection against deletion -------------------------------------------

/// Whether the rule below is safe to use. It needs a file system with
/// permissions. External drives are excluded, because on another computer an
/// ordinary user would not be allowed to lift the rule and open the folder.
pub fn can_guard(path: &Path) -> bool {
    file_system(path).is_ok_and(|fs| fs == "NTFS" || fs == "ReFS") && is_internal(path).unwrap_or(false)
}

fn is_internal(path: &Path) -> io::Result<bool> {
    bus_type(path).map(|bus| ![BusTypeUsb, BusType1394, BusTypeSd, BusTypeMmc].contains(&bus))
}

/// How the disk that holds `path` is connected.
fn bus_type(path: &Path) -> io::Result<STORAGE_BUS_TYPE> {
    let mut mount = [0u16; 512];
    let mut volume = [0u16; 64];
    // SAFETY: all buffers are passed with their real lengths.
    unsafe {
        GetVolumePathNameW(PCWSTR(wide(path).as_ptr()), &mut mount).map_err(win)?;
        GetVolumeNameForVolumeMountPointW(PCWSTR(mount.as_ptr()), &mut volume).map_err(win)?;
    }
    let len = volume.iter().position(|c| *c == 0).unwrap_or(0);
    let device = OsString::from_wide(&volume[..len.saturating_sub(1)]); // Without the final backslash.
    let device = OpenOptions::new().access_mode(0).share_mode(7).open(device)?;
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceProperty,
        QueryType: PropertyStandardQuery,
        ..Default::default()
    };
    let mut out = [0u64; 128];
    let mut got = 0;
    // SAFETY: both buffers are passed with their real sizes, and `out` is
    // aligned and large enough for the fixed part of the descriptor.
    unsafe {
        DeviceIoControl(
            HANDLE(device.as_raw_handle()),
            IOCTL_STORAGE_QUERY_PROPERTY,
            Some((&raw const query).cast()),
            size_of_val(&query) as u32,
            Some(out.as_mut_ptr().cast()),
            size_of_val(&out) as u32,
            Some(&mut got),
            None,
        )
        .map_err(win)?;
        Ok((*out.as_ptr().cast::<STORAGE_DEVICE_DESCRIPTOR>()).BusType)
    }
}

/// Adds or removes a rule that stops everyone from deleting the vault's files.
/// It prevents accidents; an administrator can always override it.
pub fn set_guard(dir: &Path, on: bool) -> io::Result<()> {
    let mut cmd = std::process::Command::new(system32("icacls.exe"));
    cmd.arg(display_path(dir));
    if on {
        cmd.args(["/deny", "*S-1-1-0:(OI)(CI)(DE,DC)"]);
    } else {
        cmd.args(["/remove:d", "*S-1-1-0"]);
    }
    let out = cmd.args(["/q"]).creation_flags(CREATE_NO_WINDOW).output()?;
    if out.status.success() {
        Ok(())
    } else {
        Err(io::Error::other("Windows refused to change the folder's permissions"))
    }
}

fn system32(exe: &str) -> PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    Path::new(&root).join("System32").join(exe)
}

// --- Explorer --------------------------------------------------------------

/// Tells Explorer to redraw a folder's icon.
pub fn refresh_icon(path: &Path) {
    let path = wide(display_path(path));
    // SAFETY: SHCNF_PATHW takes a null-terminated wide path.
    unsafe { SHChangeNotify(SHCNE_UPDATEITEM, SHCNF_PATHW, Some(path.as_ptr().cast()), None) }
}

/// Shows a folder in Explorer. Explorer does all the work: if this program
/// touched its own virtual drive and was ended at that moment, Windows would
/// hang on the drive until the next restart.
pub fn show_folder(folder: impl AsRef<OsStr>) {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    let mut arg = folder.as_ref().to_owned();
    if !arg.to_string_lossy().ends_with('\\') {
        // Explorer would split the name at a comma.
        arg = OsString::from_iter([OsStr::new("\""), &arg, OsStr::new("\"")]);
    }
    let _ = std::process::Command::new(Path::new(&root).join("explorer.exe")).raw_arg(arg).spawn();
}

/// Opens a web page in the browser.
pub fn open_page(target: &str) {
    let target = wide(target);
    // SAFETY: the strings are null-terminated and outlive the call.
    unsafe {
        ShellExecuteW(None, None, PCWSTR(target.as_ptr()), None, None, SW_SHOWNORMAL);
    }
}

const MENU_KEYS: [&str; 2] = [r"Software\Classes\Directory\shell\Droplock", r"Software\Classes\Drive\shell\Droplock"];

/// The command registered for the right-click menu, if any.
pub fn context_menu() -> Option<String> {
    read_registry(HKEY_CURRENT_USER, &format!(r"{}\command", MENU_KEYS[0]), "")
}

pub fn context_menu_command(exe: &Path) -> String {
    format!("\"{}\" \"%1\"", exe.display())
}

pub fn set_context_menu(exe: Option<&Path>) -> io::Result<()> {
    for key in MENU_KEYS {
        match exe {
            Some(exe) => {
                write_registry(key, "", "Lock or unlock with Droplock")?;
                write_registry(key, "Icon", &format!("\"{}\",0", exe.display()))?;
                write_registry(&format!(r"{key}\command"), "", &context_menu_command(exe))?;
            }
            None => {
                // SAFETY: the key name is null-terminated.
                let r = unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, PCWSTR(wide(key).as_ptr())) };
                if r.is_err() && r != windows::Win32::Foundation::ERROR_FILE_NOT_FOUND {
                    return Err(io::Error::from_raw_os_error(r.0 as i32));
                }
            }
        }
    }
    // SAFETY: SHCNE_ASSOCCHANGED takes no items.
    unsafe { SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, None, None) };
    Ok(())
}

fn write_registry(key: &str, name: &str, value: &str) -> io::Result<()> {
    let value = wide(value);
    // SAFETY: the data pointer and its length in bytes describe `value`.
    let r = unsafe {
        RegSetKeyValueW(
            HKEY_CURRENT_USER,
            PCWSTR(wide(key).as_ptr()),
            PCWSTR(wide(name).as_ptr()),
            REG_SZ.0,
            Some(value.as_ptr().cast()),
            (value.len() * 2) as u32,
        )
    };
    if r.is_ok() { Ok(()) } else { Err(io::Error::from_raw_os_error(r.0 as i32)) }
}

pub fn read_registry(root: HKEY, key: &str, name: &str) -> Option<String> {
    let mut buf = [0u16; 2048];
    let mut size = size_of_val(&buf) as u32;
    // SAFETY: the buffer is passed with its real size in bytes.
    let r = unsafe {
        RegGetValueW(
            root,
            PCWSTR(wide(key).as_ptr()),
            PCWSTR(wide(name).as_ptr()),
            RRF_RT_REG_SZ,
            None,
            Some(buf.as_mut_ptr().cast()),
            Some(&mut size),
        )
    };
    let len = buf.iter().position(|c| *c == 0)?;
    r.is_ok().then(|| OsString::from_wide(&buf[..len]).to_string_lossy().into_owned())
}

// --- Protecting Droplock itself --------------------------------------------

/// Makes life harder for other programs of the same user. Called first.
pub fn harden_process() {
    // SAFETY: plain calls with valid constants and correctly sized structures.
    unsafe {
        // Load libraries only from System32, never from next to the program.
        let _ = SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
        // No libraries from the network or written by sandboxed programs.
        let mut policy = PROCESS_MITIGATION_IMAGE_LOAD_POLICY::default();
        policy.Anonymous.Flags = 0b111;
        let _ = SetProcessMitigationPolicy(ProcessImageLoadPolicy, (&raw const policy).cast(), size_of_val(&policy));
        // A crash must not write a memory dump, which would contain keys.
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    }
    let _ = restrict_process();
}

/// Denies other programs of this user the right to read this program's memory.
/// Administrators can still do it.
fn restrict_process() -> io::Result<()> {
    let sid = current_user_sid()?;
    // Synchronize, query limited information, terminate. The owner's implicit
    // right to change these rules is taken away with OWNER RIGHTS (OW).
    let sd = descriptor(&format!("D:P(A;;0x101001;;;{sid})(A;;0x101001;;;SY)(A;;RC;;;OW)"))?;
    let mut acl = std::ptr::null_mut();
    let (mut present, mut defaulted) = (windows::core::BOOL(0), windows::core::BOOL(0));
    // SAFETY: `sd` is a valid self-relative descriptor that outlives `acl`.
    unsafe {
        let sd = PSECURITY_DESCRIPTOR(sd.as_ptr().cast_mut().cast());
        GetSecurityDescriptorDacl(sd, &mut present, &mut acl, &mut defaulted).map_err(win)?;
        let info = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
        let r = SetSecurityInfo(GetCurrentProcess(), SE_KERNEL_OBJECT, info, None, None, Some(acl), None);
        if r.is_ok() { Ok(()) } else { Err(io::Error::from_raw_os_error(r.0 as i32)) }
    }
}

/// Keeps memory out of the page file. Windows allows this for small amounts.
pub fn keep_in_memory<T>(value: &T) {
    // SAFETY: the range is one live object.
    let _ = unsafe { VirtualLock(std::ptr::from_ref(value).cast(), size_of::<T>()) };
}

/// Gets zeroed memory directly from Windows.
pub fn alloc_pages(size: usize) -> Option<*mut u8> {
    // SAFETY: asks for new memory and touches nothing else.
    let start = unsafe { VirtualAlloc(None, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) };
    (!start.is_null()).then_some(start.cast())
}

/// # Safety
/// `start` must come from [`alloc_pages`] and must not be used afterwards.
pub unsafe fn free_pages(start: *mut u8) {
    // SAFETY: promised by the caller.
    let _ = unsafe { VirtualFree(start.cast(), 0, MEM_RELEASE) };
}

/// Hides a window from screenshots, screen sharing and Windows Recall.
pub fn hide_from_capture(window: isize, hide: bool) {
    let mode = if hide { WDA_EXCLUDEFROMCAPTURE } else { WDA_NONE };
    // SAFETY: an invalid handle only makes the call fail.
    let _ = unsafe { SetWindowDisplayAffinity(HWND(window as *mut _), mode) };
}

static COPIED: AtomicU32 = AtomicU32::new(0);

/// Copies a secret, keeps it out of the clipboard history and the cloud
/// clipboard, and removes it after half a minute.
pub fn copy_secret(text: &str) -> io::Result<()> {
    let put = |format: u32, bytes: &[u8]| -> io::Result<()> {
        // SAFETY: the block is as large as `bytes`; the clipboard owns it after
        // success.
        unsafe {
            let block = GlobalAlloc(GMEM_MOVEABLE, bytes.len()).map_err(win)?;
            let at = GlobalLock(block);
            if at.is_null() {
                return Err(io::Error::last_os_error());
            }
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), at.cast(), bytes.len());
            let _ = GlobalUnlock(block);
            SetClipboardData(format, Some(HANDLE(block.0))).map_err(win).map(drop)
        }
    };
    let text: zeroize::Zeroizing<Vec<u8>> =
        zeroize::Zeroizing::new(wide(text).iter().flat_map(|c| c.to_le_bytes()).collect());
    // SAFETY: opened and closed in pairs; the names are null-terminated.
    unsafe {
        OpenClipboard(None).map_err(win)?;
        let result = EmptyClipboard().map_err(win).and_then(|()| {
            for name in [
                "ExcludeClipboardContentFromMonitorProcessing",
                "CanIncludeInClipboardHistory",
                "CanUploadToCloudClipboard",
            ] {
                put(RegisterClipboardFormatW(PCWSTR(wide(name).as_ptr())), &0u32.to_le_bytes())?;
            }
            put(13, &text) // CF_UNICODETEXT
        });
        let _ = CloseClipboard();
        COPIED.store(GetClipboardSequenceNumber(), SeqCst);
        result?;
    }
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(30));
        clear_copied_secret();
    });
    Ok(())
}

/// Empties the clipboard if it still holds the last secret.
pub fn clear_copied_secret() {
    let copied = COPIED.swap(0, SeqCst);
    // SAFETY: opened and closed in pairs.
    unsafe {
        if copied != 0 && copied == GetClipboardSequenceNumber() && OpenClipboard(None).is_ok() {
            let _ = EmptyClipboard();
            let _ = CloseClipboard();
        }
    }
}

static WORKING: AtomicUsize = AtomicUsize::new(0);

/// Exists while files are being encrypted or decrypted. Keeps the computer from
/// going to sleep, and, with [`guard_shutdown`], from shutting down unasked.
pub struct Working(());

impl Working {
    /// Must be dropped by the thread that called this.
    #[allow(clippy::new_without_default)]
    pub fn new() -> Working {
        WORKING.fetch_add(1, SeqCst);
        // SAFETY: only sets a flag of this thread.
        unsafe { SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED) };
        Working(())
    }
}

impl Drop for Working {
    fn drop(&mut self) {
        // SAFETY: as above.
        unsafe { SetThreadExecutionState(ES_CONTINUOUS) };
        WORKING.fetch_sub(1, SeqCst);
    }
}

static WINDOW_PROCEDURE: AtomicIsize = AtomicIsize::new(0);

/// Lets Windows tell the user that Droplock is still working when they shut
/// down, sign out or restart. They can still choose to do it anyway.
pub fn guard_shutdown(window: isize) {
    unsafe extern "system" fn procedure(window: HWND, message: u32, w: WPARAM, l: LPARAM) -> LRESULT {
        // SAFETY: Windows calls this with valid arguments, which are passed on
        // to the procedure that was set before.
        unsafe {
            if message == WM_QUERYENDSESSION {
                if WORKING.load(SeqCst) > 0 {
                    let why = wide("Droplock is still encrypting or decrypting your files.");
                    let _ = ShutdownBlockReasonCreate(window, PCWSTR(why.as_ptr()));
                    return LRESULT(0);
                }
                let _ = ShutdownBlockReasonDestroy(window);
            }
            let before = std::mem::transmute::<isize, WNDPROC>(WINDOW_PROCEDURE.load(SeqCst));
            CallWindowProcW(before, window, message, w, l)
        }
    }
    let window = HWND(window as *mut _);
    // SAFETY: called by the thread of the window, so no message arrives between
    // these steps. An invalid handle only makes the calls fail.
    unsafe {
        let before = GetWindowLongPtrW(window, GWLP_WNDPROC);
        if before != 0 {
            WINDOW_PROCEDURE.store(before, SeqCst);
            SetWindowLongPtrW(window, GWLP_WNDPROC, procedure as *const () as isize);
        }
    }
}

/// How much larger than usual the user wants text to be: 1.0 to 2.25.
pub fn text_scale() -> f32 {
    let (mut percent, mut size) = (100u32, 4u32);
    let key = wide(r"Software\Microsoft\Accessibility");
    let name = wide("TextScaleFactor");
    // SAFETY: the buffer is passed with its real size.
    let r = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            PCWSTR(key.as_ptr()),
            PCWSTR(name.as_ptr()),
            RRF_RT_REG_DWORD,
            None,
            Some((&raw mut percent).cast()),
            Some(&mut size),
        )
    };
    if r.is_ok() { percent.clamp(100, 225) as f32 / 100.0 } else { 1.0 }
}

/// The colors of a high contrast theme, each as red, green and blue.
#[derive(Clone, Copy)]
pub struct Contrast {
    pub window: [u8; 3],
    pub text: [u8; 3],
    pub link: [u8; 3],
    pub button: [u8; 3],
    pub button_text: [u8; 3],
}

/// Set if the user has turned on a high contrast theme in Windows.
pub fn high_contrast() -> Option<Contrast> {
    let mut info = HIGHCONTRASTW { cbSize: size_of::<HIGHCONTRASTW>() as u32, ..Default::default() };
    // SAFETY: the structure has the size it says.
    unsafe {
        SystemParametersInfoW(SPI_GETHIGHCONTRAST, info.cbSize, Some((&raw mut info).cast()), Default::default())
            .ok()?;
        let color = |index| {
            let [r, g, b, _] = GetSysColor(index).to_le_bytes();
            [r, g, b]
        };
        info.dwFlags.contains(HCF_HIGHCONTRASTON).then(|| Contrast {
            window: color(COLOR_WINDOW),
            text: color(COLOR_WINDOWTEXT),
            link: color(COLOR_HOTLIGHT),
            button: color(COLOR_HIGHLIGHT),
            button_text: color(COLOR_HIGHLIGHTTEXT),
        })
    }
}

/// Whether the user has locked the screen or switched to another account.
pub fn screen_locked() -> bool {
    let mut data = PWSTR::null();
    let mut len = 0;
    // SAFETY: on success `data` points to a WTSINFOEXW that we free.
    unsafe {
        if WTSQuerySessionInformationW(None, WTS_CURRENT_SESSION, WTSSessionInfoEx, &mut data, &mut len).is_err() {
            return false;
        }
        let info = data.0.cast::<WTSINFOEXW>().read_unaligned();
        WTSFreeMemory(data.0.cast());
        info.Level == 1 && info.Data.WTSInfoExLevel1.SessionFlags == 0 // WTS_SESSIONSTATE_LOCK
    }
}

/// Time since the last key press or mouse movement.
pub fn idle_time() -> Duration {
    let mut info = LASTINPUTINFO { cbSize: size_of::<LASTINPUTINFO>() as u32, dwTime: 0 };
    // SAFETY: the size field is set as required.
    unsafe {
        if !GetLastInputInfo(&mut info).as_bool() {
            return Duration::ZERO;
        }
        Duration::from_millis(u64::from(GetTickCount().wrapping_sub(info.dwTime)))
    }
}

// --- Security --------------------------------------------------------------

/// A security descriptor that gives access to the current user (and Windows
/// itself) only. Used for the virtual drive, so that other accounts on this
/// computer cannot read it while it is open.
pub fn private_descriptor() -> io::Result<Vec<u8>> {
    let sid = current_user_sid()?;
    descriptor(&format!("O:{sid}G:{sid}D:P(A;;FA;;;SY)(A;;FA;;;{sid})"))
}

fn descriptor(sddl: &str) -> io::Result<Vec<u8>> {
    let sddl = wide(sddl);
    let mut sd = PSECURITY_DESCRIPTOR::default();
    let mut len = 0u32;
    // SAFETY: on success `sd` points to `len` bytes that we copy, then free.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            Some(&mut len),
        )
        .map_err(win)?;
        let bytes = std::slice::from_raw_parts(sd.0.cast::<u8>(), len as usize).to_vec();
        windows::Win32::Foundation::LocalFree(Some(windows::Win32::Foundation::HLOCAL(sd.0)));
        Ok(bytes)
    }
}

fn current_user_sid() -> io::Result<String> {
    // SAFETY: the token is closed once; the u64 buffer is aligned for
    // TOKEN_USER; the SID string is copied before being freed.
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).map_err(win)?;
        let mut buf = [0u64; 32];
        let mut len = 0;
        let got =
            GetTokenInformation(token, TokenUser, Some(buf.as_mut_ptr().cast()), size_of_val(&buf) as u32, &mut len);
        let _ = CloseHandle(token);
        got.map_err(win)?;
        let user = &*buf.as_ptr().cast::<TOKEN_USER>();
        let mut text = PWSTR::null();
        ConvertSidToStringSidW(user.User.Sid, &mut text).map_err(win)?;
        let sid = text.to_string().map_err(io::Error::other);
        windows::Win32::Foundation::LocalFree(Some(windows::Win32::Foundation::HLOCAL(text.0.cast())));
        sid
    }
}
