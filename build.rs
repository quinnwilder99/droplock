fn main() {
    println!("cargo:rerun-if-changed=assets/droplock.ico");
    println!("cargo:rerun-if-changed=assets/droplock.manifest");
    println!("cargo:rerun-if-changed=build.rs");
    // Load WinFsp only when a virtual drive is opened, so that Droplock also
    // starts on computers that do not have it.
    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let dll = if arch == "aarch64" { "winfsp-a64.dll" } else { "winfsp-x64.dll" };
    println!("cargo:rustc-link-lib=dylib=delayimp");
    if std::env::var_os("CARGO_FEATURE_DRIVE").is_some() {
        println!("cargo:rustc-link-arg=/DELAYLOAD:{dll}");
    }
    // Load these only after `harden_process` has run. At startup Windows would
    // look for the libraries that *they* need next to the program first, so a
    // GLU32.dll in the folder would run before any code of ours.
    for dll in ["opengl32", "uiautomationcore", "dwmapi", "uxtheme", "wtsapi32", "dxgi", "setupapi"] {
        println!("cargo:rustc-link-arg=/DELAYLOAD:{dll}.dll");
    }
    println!("cargo:rustc-link-arg=/IGNORE:4199"); // Test programs that do not use it.
    // Look for system libraries only in System32. A program that runs from
    // USB sticks must not pick up a DLL that somebody placed next to it.
    println!("cargo:rustc-link-arg=/DEPENDENTLOADFLAG:0x800");
    // The same source gives the same file: no time of building inside.
    println!("cargo:rustc-link-arg=/Brepro");
    // Let the processor protect return addresses, where it can.
    if arch == "x86_64" {
        println!("cargo:rustc-link-arg=/CETCOMPAT");
    }

    let mut res = winresource::WindowsResource::new();
    res.set_icon("assets/droplock.ico");
    res.set("ProductName", "Droplock");
    res.set("FileDescription", "Droplock - folder encryption");
    res.set("InternalName", "Droplock");
    res.set("OriginalFilename", "Droplock.exe");
    res.set("CompanyName", "Droplock");
    res.set("LegalCopyright", "Copyright (c) 2026 the Droplock authors");
    res.set_manifest(include_str!("assets/droplock.manifest"));
    res.compile().expect("the Windows SDK resource compiler is required");
}
