//! Checks the finished program file.

/// The libraries Windows loads before `main`. While it does, it looks for what
/// those libraries need next to the program first, where an attacker may have
/// put a fake one. So each must be one that Windows always takes from System32
/// ("KnownDLLs"), or need nothing outside of those. Anything else belongs in the
/// list of delayed libraries in `build.rs`.
const SAFE_AT_START: [&str; 13] = [
    "advapi32.dll",
    "api-ms-win-core-synch-l1-2-0.dll",
    "bcryptprimitives.dll",
    "combase.dll",
    "gdi32.dll",
    "imm32.dll",
    "kernel32.dll",
    "ntdll.dll",
    "ole32.dll",
    "oleaut32.dll",
    "shcore.dll",
    "shell32.dll",
    "user32.dll",
];

#[test]
fn only_safe_libraries_are_loaded_at_start() {
    let exe = std::fs::read(env!("CARGO_BIN_EXE_droplock")).unwrap();
    let u16_at = |at: usize| usize::from(u16::from_le_bytes(exe[at..at + 2].try_into().unwrap()));
    let u32_at = |at: usize| u32::from_le_bytes(exe[at..at + 4].try_into().unwrap()) as usize;

    let pe = u32_at(0x3c);
    let optional = pe + 24;
    assert_eq!(u16_at(optional), 0x20b, "a 64-bit program");
    let sections = optional + u16_at(pe + 20);
    let file_offset = |address: usize| {
        (0..u16_at(pe + 6))
            .map(|i| sections + 40 * i)
            .find(|&s| (u32_at(s + 12)..u32_at(s + 12) + u32_at(s + 16)).contains(&address))
            .map(|s| address - u32_at(s + 12) + u32_at(s + 20))
            .unwrap()
    };
    // The import table is the second data directory.
    let imports = file_offset(u32_at(optional + 112 + 8));
    let names: Vec<String> = (0..)
        .map(|i| u32_at(imports + 20 * i + 12))
        .take_while(|&name| name != 0)
        .map(|name| {
            exe[file_offset(name)..].iter().take_while(|&&b| b != 0).map(|&b| b.to_ascii_lowercase() as char).collect()
        })
        .collect();

    assert!(names.iter().any(|n| n == "kernel32.dll"), "{names:?}");
    let unsafe_ones: Vec<_> = names.iter().filter(|n| !SAFE_AT_START.contains(&n.as_str())).collect();
    assert!(unsafe_ones.is_empty(), "loaded before main: {unsafe_ones:?}");
}
