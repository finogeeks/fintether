# Install unsigned fintetherd.exe for the current user (Windows x64 / AMD64 only).
# From an extracted release folder:
#   pwsh -NoProfile -File install.ps1
# From a .zip on disk (install.ps1 must be next to uninstall.ps1, typically after unzip):
#   pwsh -NoProfile -File install.ps1 -ArchivePath C:\path\fintetherd-v0.1.2-windows-x64.zip
param(
    [string] $ArchivePath = ""
)

$ErrorActionPreference = "Stop"

if (-not $env:LOCALAPPDATA) {
    throw "LOCALAPPDATA is not set; this installer is for Windows only."
}

# PROCESSOR_ARCHITEW6432 holds the native architecture when running under WOW64;
# an x64 shell on ARM64 Windows reports AMD64, so check the native value first.
$Arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
if ($Arch -ne "AMD64") {
    throw "This package targets Windows x64 (AMD64) only. Got: $Arch"
}

# Source tree name is uninstall.ps1; review dist copies it as windows-uninstall.ps1.
$UninstallSrc = @("uninstall.ps1", "windows-uninstall.ps1") |
    ForEach-Object { Join-Path $PSScriptRoot $_ } |
    Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } |
    Select-Object -First 1
if (-not $UninstallSrc) {
    throw "uninstall.ps1 (or windows-uninstall.ps1) not found next to this installer."
}

$Root = Join-Path $env:LOCALAPPDATA "FinTether"
$BinDir = Join-Path $Root "bin"
$UninstallDest = Join-Path $Root "uninstall-windows.ps1"
New-Item -ItemType Directory -Force -Path $BinDir | Out-Null

$ExeSrc = $null
if ($ArchivePath) {
    if (-not (Test-Path -LiteralPath $ArchivePath -PathType Leaf)) {
        throw "Archive not found: $ArchivePath"
    }
    $Tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("fintether-extract-" + [guid]::NewGuid())
    try {
        Expand-Archive -LiteralPath $ArchivePath -DestinationPath $Tmp -Force
        $Exe = Get-ChildItem -LiteralPath $Tmp -Recurse -Filter "fintetherd.exe" | Select-Object -First 1
        if (-not $Exe) { throw "fintetherd.exe not found in archive." }
        $ExeSrc = $Exe.FullName
    }
    finally {
        if (Test-Path -LiteralPath $Tmp) {
            Remove-Item -LiteralPath $Tmp -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
} else {
    $LocalExe = Join-Path $PSScriptRoot "fintetherd.exe"
    if (Test-Path -LiteralPath $LocalExe -PathType Leaf) {
        $ExeSrc = $LocalExe
    } else {
        throw "Pass -ArchivePath to the release .zip, or run this script from an extracted release folder containing fintetherd.exe."
    }
}

Copy-Item -LiteralPath $ExeSrc -Destination (Join-Path $BinDir "fintetherd.exe") -Force
Copy-Item -LiteralPath $UninstallSrc -Destination $UninstallDest -Force

@"
FinTether device daemon (unsigned).
Binary: $BinDir\fintetherd.exe
Uninstall: $UninstallDest

SmartScreen may warn on first run. This script does not register a Windows Service.
Guided pair/connect are not supported on Windows yet.
"@ | Set-Content -LiteralPath (Join-Path $Root "README-INSTALLED.txt")

Write-Host "Installed $BinDir\fintetherd.exe"
Write-Host "Uninstall: $UninstallDest"
Write-Host "Add to PATH for this session: `$env:PATH = `"$BinDir;`$env:PATH`""