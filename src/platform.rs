//! Everything that talks to Windows directly.

use crate::tree::{Meta, Stream};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, FileTimes, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::{FileTimesExt, MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};
use windows::Win32::Foundation::{CloseHandle, ERROR_HANDLE_EOF, HANDLE};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    GetTokenInformation, PSECURITY_DESCRIPTOR, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows::Win32::Storage::FileSystem::*;
use windows::Win32::System::IO::DeviceIoControl;
use windows::Win32::System::Ioctl::*;
use windows::Win32::System::Registry::*;
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::Win32::UI::Shell::{
    SHCNE_ASSOCCHANGED, SHCNE_UPDATEITEM, SHCNF_IDLIST, SHCNF_PATHW, SHChangeNotify, ShellExecuteW,
};
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows::core::{PCWSTR, PWSTR};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const DELETE: u32 = 0x0001_0000;
const GENERIC_READ: u32 = 0x8000_0000;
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

pub fn meta(md: &fs::Metadata) -> Meta {
    Meta::new(md.file_attributes(), md.creation_time(), md.last_write_time())
}

pub fn filetime(ft: u64) -> SystemTime {
    // FILETIME counts 100 ns ticks since 1601.
    const EPOCH_DIFF: u64 = 116_444_736_000_000_000;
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
    unsafe { SetFileAttributesW(PCWSTR(wide(path).as_ptr()), FILE_FLAGS_AND_ATTRIBUTES(attrs)) }
        .map_err(win)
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
pub fn overwrite(path: &Path) -> io::Result<()> {
    let mut f = OpenOptions::new().write(true).open(path)?;
    let len = f.metadata()?.len();
    let zeros = vec![0u8; 1024 * 1024];
    let mut left = len;
    while left > 0 {
        let n = left.min(zeros.len() as u64) as usize;
        f.write_all(&zeros[..n])?;
        left -= n as u64;
    }
    f.sync_data()
}

pub fn link_count(file: &File) -> io::Result<u32> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle is valid for the lifetime of `file`.
    unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info) }.map_err(win)?;
    Ok(info.nNumberOfLinks)
}

const MAX_STREAM: u64 = 4 * 1024 * 1024;

/// Reads the alternate data streams of a file.
pub fn read_streams(path: &Path) -> io::Result<Vec<Stream>> {
    let mut data = WIN32_FIND_STREAM_DATA::default();
    let mut out = Vec::new();
    // SAFETY: `data` is the structure FindStreamInfoStandard requires.
    let find = unsafe {
        FindFirstStreamW(
            PCWSTR(wide(path).as_ptr()),
            FindStreamInfoStandard,
            (&raw mut data).cast(),
            None,
        )
    };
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
    fs::write(stream_path(path, &stream.name), &stream.data)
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
    unsafe {
        GetDiskFreeSpaceExW(
            PCWSTR(wide(path).as_ptr()),
            Some(&mut space.free),
            Some(&mut space.total),
            None,
        )
    }
    .map_err(win)?;
    Ok(space)
}

/// The file system's name, such as "NTFS" or "FAT32".
pub fn file_system(path: &Path) -> io::Result<String> {
    let mut root = [0u16; 512];
    let mut name = [0u16; 64];
    // SAFETY: all buffers are passed with their real lengths.
    unsafe {
        GetVolumePathNameW(PCWSTR(wide(path).as_ptr()), &mut root).map_err(win)?;
        GetVolumeInformationW(PCWSTR(root.as_ptr()), None, None, None, None, Some(&mut name)).map_err(win)?;
    }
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
        let p = fs::canonicalize(p).unwrap_or_else(|_| p.to_owned());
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
    let inside = |path: &str, dir: &str| {
        path == dir || path.strip_prefix(dir).is_some_and(|rest| rest.starts_with('\\'))
    };
    for name in ["SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"] {
        if var(name).is_some_and(|dir| inside(&root, &dir)) {
            return Some("This folder belongs to Windows or to installed programs.");
        }
    }
    for name in [
        "SystemDrive", "SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramData", "PUBLIC",
        "USERPROFILE", "APPDATA", "LOCALAPPDATA",
    ] {
        if var(name).is_some_and(|dir| inside(&dir, &root)) {
            return Some("Windows or your user account needs files in this folder to work. Choose a folder inside it instead.");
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
    let bus = unsafe {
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
        (*out.as_ptr().cast::<STORAGE_DEVICE_DESCRIPTOR>()).BusType
    };
    Ok(![BusTypeUsb, BusType1394, BusTypeSd, BusTypeMmc].contains(&bus))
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

/// Opens a folder in Explorer or a web page in the browser.
pub fn shell_open(target: impl AsRef<OsStr>) {
    let target = wide(target);
    // SAFETY: the strings are null-terminated and outlive the call.
    unsafe {
        ShellExecuteW(None, None, PCWSTR(target.as_ptr()), None, None, SW_SHOWNORMAL);
    }
}

const MENU_KEYS: [&str; 2] =
    [r"Software\Classes\Directory\shell\Droplock", r"Software\Classes\Drive\shell\Droplock"];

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

// --- Security --------------------------------------------------------------

/// A security descriptor that gives access to the current user (and Windows
/// itself) only. Used for the virtual drive, so that other accounts on this
/// computer cannot read it while it is open.
pub fn private_descriptor() -> io::Result<Vec<u8>> {
    let sid = current_user_sid()?;
    let sddl = wide(format!("O:{sid}G:{sid}D:P(A;;FA;;;SY)(A;;FA;;;{sid})"));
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
        let got = GetTokenInformation(
            token,
            TokenUser,
            Some(buf.as_mut_ptr().cast()),
            size_of_val(&buf) as u32,
            &mut len,
        );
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
