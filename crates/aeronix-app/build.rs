//! Compiles the Slint UI and embeds the Windows resources: icon, version information and the
//! application manifest (DPI awareness, common controls v6, and the UAC level).
//!
//! The manifest asks for no elevation. Release builds elevate themselves at start (see
//! `elevate_if_needed` in main.rs) except for `--tray`, the tiny sign-in launcher that Windows runs
//! from the Run key. Windows silently skips Run entries whose manifest demands elevation, and the
//! Run key is what lists Aeronix under Startup apps in Task Manager.

use std::path::PathBuf;

fn main() {
    let config = slint_build::CompilerConfiguration::new().with_style("fluent-dark".into());
    slint_build::compile_with_config("ui/main.slint", config).expect("Slint UI failed to compile");

    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let root = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("..").join("..");
    let icon = root.join("assets").join("aeronix.ico").canonicalize().expect("assets/aeronix.ico is missing");
    let level = "asInvoker";
    let version = std::env::var("CARGO_PKG_VERSION").unwrap();
    let parts: Vec<u32> = version.split('.').map(|p| p.parse().unwrap_or(0)).chain(std::iter::repeat(0)).take(4).collect();
    let comma = parts.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(",");

    let manifest = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="{v}.0" processorArchitecture="*" name="Aeronix.Antivirus" type="win32"/>
  <description>Aeronix Antivirus</description>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="{level}" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}}"/>
    </application>
  </compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
      <longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>
    </windowsSettings>
  </application>
</assembly>
"#,
        v = version
    );
    let manifest_path = out.join("aeronix.manifest");
    std::fs::write(&manifest_path, manifest).unwrap();

    let esc = |p: &PathBuf| p.display().to_string().replace(r"\\?\", "").replace('\\', "\\\\");
    let rc = format!(
        r#"#pragma code_page(65001)
1 ICON "{icon}"
1 24 "{manifest}"
1 VERSIONINFO
FILEVERSION {comma}
PRODUCTVERSION {comma}
FILEOS 0x40004
FILETYPE 0x1
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904B0"
    BEGIN
      VALUE "CompanyName", "Kurt Eronn Martin"
      VALUE "FileDescription", "Aeronix Antivirus"
      VALUE "FileVersion", "{version}"
      VALUE "InternalName", "aeronix"
      VALUE "LegalCopyright", "Copyright (C) Kurt Eronn Martin"
      VALUE "OriginalFilename", "Aeronix Antivirus.exe"
      VALUE "ProductName", "Aeronix Antivirus"
      VALUE "ProductVersion", "{version}"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x409, 1200
  END
END
"#,
        icon = esc(&icon),
        manifest = esc(&manifest_path),
    );
    let rc_path = out.join("aeronix.rc");
    std::fs::write(&rc_path, rc).unwrap();
    embed_resource::compile(&rc_path, embed_resource::NONE).manifest_required().unwrap();

    // Aeronix Browser is carried inside the setup program when it has been built first
    // (build.ps1 builds it before the app). Without it, setup installs Aeronix alone.
    println!("cargo::rustc-check-cfg=cfg(has_browser)");
    let profile = std::env::var("PROFILE").unwrap_or_else(|_| "debug".into());
    let browser = root.join("target").join(&profile).join("aeronix-browser.exe");
    if browser.is_file() {
        let b = browser.canonicalize().unwrap_or(browser.clone());
        println!("cargo:rustc-cfg=has_browser");
        println!("cargo:rustc-env=AERONIX_BROWSER_BIN={}", b.display().to_string().replace(r"\\?\", ""));
    }
    println!("cargo:rerun-if-changed={}", browser.display());
    println!("cargo:rerun-if-changed=ui");
    println!("cargo:rerun-if-changed=../../assets/aeronix.ico");
    println!("cargo:rerun-if-env-changed=PROFILE");
}
