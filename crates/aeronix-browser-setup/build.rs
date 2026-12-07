//! Embeds the Windows resources of Aeronix Browser: icon, version information and a manifest
//! (per-monitor DPI awareness, normal user rights: the browser never runs as administrator).

use std::path::PathBuf;

fn main() {
    let config = slint_build::CompilerConfiguration::new().with_style("fluent-dark".into());
    slint_build::compile_with_config("ui/browser.slint", config).expect("Slint UI failed to compile");

    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let root = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("..").join("..");
    let icon = root.join("assets").join("aeronix.ico").canonicalize().expect("assets/aeronix.ico is missing");
    let version = std::env::var("CARGO_PKG_VERSION").unwrap();
    let parts: Vec<u32> = version.split('.').map(|p| p.parse().unwrap_or(0)).chain(std::iter::repeat(0)).take(4).collect();
    let comma = parts.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(",");

    let manifest = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="{version}.0" processorArchitecture="*" name="Aeronix.Browser.Setup" type="win32"/>
  <description>Aeronix Browser Setup</description>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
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
    </windowsSettings>
  </application>
</assembly>
"#
    );
    let manifest_path = out.join("setup.manifest");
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
      VALUE "FileDescription", "Aeronix Browser Setup"
      VALUE "FileVersion", "{version}"
      VALUE "InternalName", "aeronix-browser-setup"
      VALUE "LegalCopyright", "Copyright (C) Kurt Eronn Martin"
      VALUE "OriginalFilename", "AeronixBrowserSetup.exe"
      VALUE "ProductName", "Aeronix Browser Setup"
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
    let rc_path = out.join("setup.rc");
    std::fs::write(&rc_path, rc).unwrap();
    embed_resource::compile(&rc_path, embed_resource::NONE).manifest_required().unwrap();

    // What the installer carries: the browser, and optionally the Aeronix Antivirus setup program.
    println!("cargo::rustc-check-cfg=cfg(has_browser)");
    println!("cargo::rustc-check-cfg=cfg(has_av)");
    println!("cargo::rustc-check-cfg=cfg(has_uninstaller)");
    let profile = std::env::var("PROFILE").unwrap_or_else(|_| "debug".into());
    let clean = |p: PathBuf| p.canonicalize().unwrap_or(p).display().to_string().replace(r"\\?\", "");
    let browser = root.join("target").join(&profile).join("aeronix-browser.exe");
    if browser.is_file() {
        println!("cargo:rustc-cfg=has_browser");
        println!("cargo:rustc-env=AERONIX_BROWSER_BIN={}", clean(browser.clone()));
    }
    let av = root.join("target").join(&profile).join("aeronix.exe");
    if av.is_file() {
        println!("cargo:rustc-cfg=has_av");
        println!("cargo:rustc-env=AERONIX_AV_BIN={}", clean(av.clone()));
    }
    let uninstaller = root.join("target").join(&profile).join("aeronix-browser-uninstall.exe");
    if uninstaller.is_file() {
        println!("cargo:rustc-cfg=has_uninstaller");
        println!("cargo:rustc-env=AERONIX_UNINSTALL_BIN={}", clean(uninstaller.clone()));
    }
    println!("cargo:rerun-if-changed={}", uninstaller.display());
    println!("cargo:rerun-if-changed=../aeronix-app/ui/theme.slint");
    println!("cargo:rerun-if-changed=../aeronix-app/ui/wizards.slint");
    println!("cargo:rerun-if-changed={}", browser.display());
    println!("cargo:rerun-if-changed={}", av.display());
    println!("cargo:rerun-if-env-changed=PROFILE");
    println!("cargo:rerun-if-changed=ui");
    println!("cargo:rerun-if-changed=../../assets/aeronix.ico");
}
