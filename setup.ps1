<#
.SYNOPSIS
    Downloads the tools ArchiveCrack needs: hashcat, John the Ripper (for rar2john) and the
    rockyou wordlist. Everything lands under tools\ and wordlists\, which are git ignored.

.DESCRIPTION
    Run this once before crack.ps1. Re-running skips files that are already present.
    Nothing here is secret, so the downloads come straight from the official sources.
#>
[CmdletBinding()]
param(
    [string] $Root = $PSScriptRoot,
    [switch] $Force
)

$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'

$tools = Join-Path $Root 'tools'
$words = Join-Path $Root 'wordlists'
New-Item -ItemType Directory -Force -Path $tools, $words | Out-Null

function Get-File($url, $dest) {
    if ((Test-Path $dest) -and -not $Force) { Write-Host "[skip] $([IO.Path]::GetFileName($dest))"; return }
    Write-Host "[get ] $url"
    Invoke-WebRequest -Uri $url -OutFile $dest -UseBasicParsing
}

# 7zr: standalone extractor for the .7z downloads below
$sevenzr = Join-Path $tools '7zr.exe'
Get-File 'https://www.7-zip.org/a/7zr.exe' $sevenzr

# hashcat
$hcArchive = Join-Path $tools 'hashcat.7z'
$hcDir     = Join-Path $tools 'hashcat'
Get-File 'https://hashcat.net/files/hashcat-6.2.6.7z' $hcArchive
if (-not (Test-Path $hcDir) -or $Force) {
    & $sevenzr x $hcArchive "-o$tools" -y | Out-Null
    $ex = Get-ChildItem $tools -Directory -Filter 'hashcat-*' | Select-Object -First 1
    if ($ex) { if (Test-Path $hcDir) { Remove-Item $hcDir -Recurse -Force }; Rename-Item $ex.FullName $hcDir }
}

# John the Ripper (jumbo) for rar2john.exe
$johnArchive = Join-Path $tools 'john.7z'
$johnDir     = Join-Path $tools 'john'
Get-File 'https://www.openwall.com/john/k/john-1.9.0-jumbo-1-win64.7z' $johnArchive
if (-not (Test-Path $johnDir) -or $Force) {
    & $sevenzr x $johnArchive "-o$tools" -y | Out-Null
    $ex = Get-ChildItem $tools -Directory -Filter 'john-*' | Select-Object -First 1
    if ($ex) { if (Test-Path $johnDir) { Remove-Item $johnDir -Recurse -Force }; Rename-Item $ex.FullName $johnDir }
}

# rockyou wordlist
Get-File 'https://github.com/brannondorsey/naive-hashcat/releases/download/data/rockyou.txt' (Join-Path $words 'rockyou.txt')

Write-Host ""
Write-Host "[done] Tools ready. Next: .\crack.ps1 -Archive .\archive.rar" -ForegroundColor Green
