#Requires -Version 5.1
<#
.SYNOPSIS
  Download, verify, and install fintetherd on Windows x64 (user-local).

.DESCRIPTION
  FinTether Windows counterpart to install.sh: fetches fintetherd-v*-windows-x64.zip
  from GitHub Releases, verifies the SHA256SUMS line for that archive, extracts it,
  and runs install.ps1 from the bundle (installs to %LOCALAPPDATA%\FinTether\bin).

  Pin a release (recommended):
    $env:FINTETHER_VERSION = '0.1.2'
    pwsh -NoProfile -File install-windows.ps1

  Or from a tagged script URL:
    pwsh -NoProfile -File https://raw.githubusercontent.com/finogeeks/fintether/v0.1.2/install-windows.ps1

.EXAMPLE
  .\install-windows.ps1
  .\install-windows.ps1 -Version 0.1.2
#>
[CmdletBinding()]
param(
  [string] $Version = "",
  [string] $Repo = "",
  [switch] $SkipChecksum
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoDefault = "finogeeks/fintether"
if ([string]::IsNullOrWhiteSpace($Repo)) {
  $Repo = $env:FINTETHER_REPO
  if ([string]::IsNullOrWhiteSpace($Repo)) {
    $Repo = $RepoDefault
  }
}
if ($Repo -notmatch '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$') {
  throw "invalid FINTETHER_REPO: $Repo (expected owner/name)"
}

if ($env:FINTETHER_INSECURE_SKIP_CHECKSUM -eq "1") {
  $SkipChecksum = $true
}
if (-not $SkipChecksum.IsPresent -and [string]::IsNullOrWhiteSpace($Version)) {
  if (-not [string]::IsNullOrWhiteSpace($env:FINTETHER_VERSION)) {
    $Version = $env:FINTETHER_VERSION
  }
}

$Arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
if ($Arch -ne "AMD64") {
  throw "fintetherd Windows install targets x64 (AMD64) only. Got: $Arch"
}

function Write-Info([string] $Message) {
  Write-Host "==> $Message"
}

function Get-VersionTag([string] $Raw) {
  if ([string]::IsNullOrWhiteSpace($Raw)) {
    return ""
  }
  $t = $Raw.Trim()
  if ($t.StartsWith("v")) { return $t }
  return "v$t"
}

function Get-VersionStrip([string] $Tag) {
  if ($Tag.StartsWith("v")) { return $Tag.Substring(1) }
  return $Tag
}

function Resolve-ReleaseVersion {
  param([string] $RepoName, [string] $RequestedVersion)

  if (-not [string]::IsNullOrWhiteSpace($RequestedVersion)) {
    $tag = Get-VersionTag $RequestedVersion
    return @{
      Tag   = $tag
      Strip = (Get-VersionStrip $tag)
    }
  }

  Write-Info "resolving latest release for https://github.com/$RepoName"
  $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$RepoName/releases/latest" -Headers @{
    Accept = "application/vnd.github+json"
  }
  $tag = [string]$release.tag_name
  if ([string]::IsNullOrWhiteSpace($tag)) {
    throw "could not parse latest release tag from GitHub API"
  }
  return @{
    Tag   = $tag
    Strip = (Get-VersionStrip $tag)
  }
}

function Get-ExpectedSha256 {
  param([string] $SumsFile, [string] $ArchiveName)

  $escapedName = [regex]::Escape($ArchiveName)
  $pattern = "^\s*([0-9a-fA-F]{64})\s+$escapedName\s*$"
  $shaMatches = @(Select-String -Path $SumsFile -Pattern $pattern)
  if ($shaMatches.Count -ne 1) {
    throw "expected exactly one SHA256 line for $ArchiveName in SHA256SUMS (found $($shaMatches.Count))"
  }
  return $shaMatches[0].Matches[0].Groups[1].Value.ToLowerInvariant()
}

$releaseInfo = Resolve-ReleaseVersion -RepoName $Repo -RequestedVersion $Version
$versionTag = $releaseInfo.Tag
$versionStrip = $releaseInfo.Strip
$archiveName = "fintetherd-v${versionStrip}-windows-x64.zip"
$innerDirName = "fintetherd-v${versionStrip}-windows-x64"
$baseUrl = "https://github.com/$Repo/releases/download/$versionTag"
$archiveUrl = "$baseUrl/$archiveName"
$sumsUrl = "$baseUrl/SHA256SUMS"

$stage = Join-Path $env:TEMP ("fintether-install-" + [Guid]::NewGuid().ToString("n"))
New-Item -ItemType Directory -Force -Path $stage | Out-Null
try {
  $archivePath = Join-Path $stage $archiveName
  Write-Info "downloading $archiveUrl"
  Invoke-WebRequest -Uri $archiveUrl -OutFile $archivePath -UseBasicParsing

  if (-not $SkipChecksum) {
    $sumsPath = Join-Path $stage "SHA256SUMS"
    Write-Info "downloading $sumsUrl"
    Invoke-WebRequest -Uri $sumsUrl -OutFile $sumsPath -UseBasicParsing
    $expected = Get-ExpectedSha256 -SumsFile $sumsPath -ArchiveName $archiveName
    $actual = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($expected -ne $actual) {
      throw "SHA256 mismatch for $archiveName (expected $expected, got $actual)"
    }
    Write-Info "checksum OK ($archiveName)"
  } else {
    Write-Info "WARNING: skipping checksum verification"
  }

  $extractRoot = Join-Path $stage "extract"
  New-Item -ItemType Directory -Force -Path $extractRoot | Out-Null
  Expand-Archive -LiteralPath $archivePath -DestinationPath $extractRoot -Force
  $bundleDir = Join-Path $extractRoot $innerDirName
  if (-not (Test-Path -LiteralPath $bundleDir)) {
    throw "expected folder missing after extract: $bundleDir"
  }

  $installer = Join-Path $bundleDir "install.ps1"
  if (-not (Test-Path -LiteralPath $installer)) {
    throw @"
install.ps1 was not found in the release zip.
Use a release that bundles install.ps1, or unzip manually and copy fintetherd.exe to %LOCALAPPDATA%\FinTether\bin.
"@
  }

  Write-Info "running bundled installer"
  & $installer
  if ($LASTEXITCODE -ne 0) {
    throw "install.ps1 failed (exit $LASTEXITCODE)"
  }
  Write-Info "done"
  Write-Info "Guided pair/connect are not supported on Windows yet."
}
finally {
  if (Test-Path -LiteralPath $stage) {
    Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
  }
}