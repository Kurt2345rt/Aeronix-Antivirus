# Builds Aeronix Antivirus in release mode and collects the files to ship in .\dist
#   powershell -ExecutionPolicy Bypass -File build.ps1          build + test
#   powershell -ExecutionPolicy Bypass -File build.ps1 -SkipTests
param([switch]$SkipTests)
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
$cargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
if (Test-Path $cargoBin) { $env:Path = "$cargoBin;$env:Path" }
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    throw "Rust is not installed. Get it from https://rustup.rs (choose the MSVC toolchain)."
}

if (-not $SkipTests) {
    Write-Host "== Running tests" -ForegroundColor Cyan
    cargo test -p aeronix-core
    if ($LASTEXITCODE -ne 0) { throw "Tests failed." }
}

Write-Host "== Building release" -ForegroundColor Cyan
cargo build --release
if ($LASTEXITCODE -ne 0) { throw "Build failed." }

$dist = Join-Path $PSScriptRoot "dist"
New-Item -ItemType Directory -Force $dist | Out-Null
Copy-Item "target\release\aeronix.exe" (Join-Path $dist "Aeronix Antivirus.exe") -Force
# The same binary opens the setup wizard when its file name contains "setup".
Copy-Item "target\release\aeronix.exe" (Join-Path $dist "AeronixSetup.exe") -Force
Copy-Item "target\release\FeedTool.exe" (Join-Path $dist "FeedTool.exe") -Force

Write-Host "== Done" -ForegroundColor Green
Get-ChildItem $dist | Select-Object Name, @{ n = "Size (MB)"; e = { [math]::Round($_.Length / 1MB, 1) } } | Format-Table -AutoSize
