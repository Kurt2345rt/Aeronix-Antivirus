# Aeronix Antivirus 5 (Rust)

A full rewrite of Aeronix Antivirus 4.4 in Rust, with a Slint UI. It keeps the 4.x data format
(settings, signatures, quarantine and its key in `C:\ProgramData\AeronixAntivirus`), so an
upgrade keeps everything.

## Layout

| Path | What it is |
|---|---|
| `crates/aeronix-core` | Engine: scanner, heuristics, Authenticode, quarantine vault, real-time monitors, firewall, hosts blocking, processes, services, startup, security checkup, browser extensions, signed updates, installer |
| `crates/aeronix-app` | The `aeronix.exe` program: main window, tray, Windows service, setup and uninstall wizards (`ui/*.slint`) |
| `crates/feedtool` | `FeedTool.exe`: makes the signing key and signs signature feeds |

## Build

Requirements: Rust (MSVC toolchain, from https://rustup.rs) and Visual Studio Build Tools with "Desktop development with C++".

```powershell
.\build.ps1
```

`build.ps1` runs the tests, builds the release and puts these in `dist\`:

- `Aeronix Antivirus.exe`: the program
- `AeronixSetup.exe`: the same binary. It opens the setup wizard because its name contains "setup"
- `FeedTool.exe`: the signature feed tool

In VS Code, open the `aeronix-rs` folder, install the recommended extensions, then use
**Terminal > Run Task**. The tasks cover building, testing, the release build and the previews.

### Preview without admin

Debug builds run without elevation and accept `--data-dir=<folder>`, so you can try the UI without touching ProgramData:

```powershell
cargo run -p aeronix-app -- --data-dir=target\preview-data
cargo run -p aeronix-app -- --setup --data-dir=target\preview-data
cargo run -p aeronix-app -- --uninstall --data-dir=target\preview-data
```

Release builds ask for administrator rights at launch (a UAC prompt, except for `--tray`) and ignore `--data-dir`.

## Command line

| Argument | Effect |
|---|---|
| *(none)* | Open the main window |
| `--background` | Start in the tray (used by the startup task) |
| `--tray` | Sign-in launcher run from the Run key, so Aeronix shows under Task Manager > Startup apps. It starts the elevated startup task and exits |
| `--setup` | Setup wizard |
| `--uninstall [--quiet]` | Uninstall wizard; `--quiet` removes everything without asking |
| `--service` | Entry point for the Windows service (`AeronixAntivirusSvc`) |

## Signed signature updates

```powershell
FeedTool.exe keygen C:\keys                         # private.xml + public.xml
FeedTool.exe sign C:\keys\private.xml signatures.txt 2026.12.07
FeedTool.exe verify C:\keys\public.xml signatures.txt
```

Paste the contents of `public.xml` into `crates/aeronix-core/update_public_key.xml` and rebuild.
Until you do, the app refuses every feed. Never commit or ship `private.xml`.

## Signature features

Protections built into Aeronix itself, on the Protection page:

- **Lockdown:** one click cuts the PC off every network. Aeronix adds block rules for all inbound and outbound traffic (block rules win over every allow rule) and sets the firewall policy to block everything. Releasing it restores the previous policy. A red LOCKDOWN badge shows while it is on, and the uninstaller releases it.
- **Chain Breaker** (on by default): when Word, Excel, PowerPoint, Outlook or a PDF reader starts PowerShell, cmd, a script host, mshta, regsvr32, certutil or another common attack tool, Aeronix ends that process within half a second and logs an alert. This is the usual first step of a malicious document attack.
- **Live Sweep:** scans the program file of every running process right now.

"You're protected" appears only after a quick or full scan has run to the end. A stopped scan, or a scan of one folder or file, is not enough. After 14 days without a complete scan, the status asks for a new one.

## Security design

- **Hardened process:** safe DLL search path, process mitigation policies, and a single-instance mutex that only Administrators and SYSTEM can open.
- **Locked data folder:** ProgramData is ACL-locked to Administrators and SYSTEM, so normal-user malware cannot edit signatures, exclusions or the quarantine.
- **Encrypted quarantine:** quarantined files are encrypted with AES-256-CBC and every record carries an HMAC-SHA256 seal. A record that was changed is never restored.
- **Signed updates:** signature updates must be RSA-3072 / SHA-256 signed, are downloaded over HTTPS only and are capped in size. Older versions cannot be replayed.
- **Tamper protection:** the protection service runs as SYSTEM, restarts on failure, reopens the window if it is killed and checks the program file's integrity.
- **Safe external commands:** system tools run from System32 by full path with no console window. Every value passed to them is validated first (IPs, domains, paths, hashes).
- **Defender stays on:** Aeronix adds layers and only uses Defender for second opinions. It never turns Defender off.
