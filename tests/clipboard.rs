//! Copying a secret, tried on a clipboard of its own so that the user's is left
//! alone: every window station has a separate one.

use std::ffi::c_void;
use std::ptr::{null, null_mut};

#[link(name = "user32")]
unsafe extern "system" {
    fn CreateWindowStationW(name: *const u16, flags: u32, access: u32, security: *const c_void) -> *mut c_void;
    fn SetProcessWindowStation(station: *mut c_void) -> i32;
    fn OpenClipboard(window: *mut c_void) -> i32;
    fn CloseClipboard() -> i32;
    fn GetClipboardData(format: u32) -> *mut c_void;
    fn IsClipboardFormatAvailable(format: u32) -> i32;
    fn RegisterClipboardFormatW(name: *const u16) -> u32;
}
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GlobalLock(block: *mut c_void) -> *mut c_void;
    fn GlobalUnlock(block: *mut c_void) -> i32;
}

const TEXT: u32 = 13;

fn text() -> Option<String> {
    // SAFETY: the clipboard text is null-terminated and stays while it is open.
    unsafe {
        assert_ne!(OpenClipboard(null_mut()), 0);
        let block = GetClipboardData(TEXT);
        let result = (!block.is_null()).then(|| {
            let start = GlobalLock(block).cast::<u16>();
            let len = (0..).take_while(|&i| *start.add(i) != 0).count();
            let text = String::from_utf16_lossy(std::slice::from_raw_parts(start, len));
            GlobalUnlock(block);
            text
        });
        CloseClipboard();
        result
    }
}

#[test]
fn a_copied_secret_stays_out_of_the_history_and_is_removed() {
    // SAFETY: plain calls; the names are null-terminated.
    unsafe {
        let station = CreateWindowStationW(null(), 0, 0x37f, null());
        assert!(!station.is_null() && SetProcessWindowStation(station) != 0, "{}", std::io::Error::last_os_error());
    }
    droplock::platform::copy_secret("ABCD-EFGH").unwrap();
    assert_eq!(text().as_deref(), Some("ABCD-EFGH"));
    for name in
        ["ExcludeClipboardContentFromMonitorProcessing", "CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"]
    {
        let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
        // SAFETY: as above.
        assert!(unsafe { IsClipboardFormatAvailable(RegisterClipboardFormatW(wide.as_ptr())) } != 0, "{name}");
    }
    droplock::platform::clear_copied_secret();
    assert_eq!(text(), None);
}
