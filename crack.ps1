<#
.SYNOPSIS
    ArchiveCrack: GPU password recovery for RAR, ZIP and 7z archives, built on hashcat and
    John the Ripper.

.DESCRIPTION
    Extracts the password verifier from an archive header with the matching *2john extractor,
    detects the hashcat mode automatically, then runs a staged attack (dictionary, dictionary
    plus rules, then masks) and stops the moment the password is found.

    Supported formats and hashcat modes:
        RAR3 (headers encrypted, -hp)  -> 12500
        RAR3 (data encrypted, -p)      -> 23700
        RAR5                           -> 13000
        7-Zip                          -> 11600
        ZIP (WinZip AES)               -> 13600
        ZIP (legacy PKZIP)             -> 17200

    The tool never opens, lists or extracts the files inside the archive. It only tests
    password candidates against the small verifier block from the header.

    Use this only on archives you own or are explicitly authorized to test.

.PARAMETER Archive
    Path to the .rar, .zip or .7z file whose password you want to recover.

.PARAMETER Root
    Project root that holds tools\ and wordlists\. Defaults to the script folder.

.PARAMETER HashcatDir
    Folder with hashcat.exe. Default: <Root>\tools\hashcat.

.PARAMETER JohnRun
    Folder with the *2john extractors. Default: autodetected under <Root>\tools.

.PARAMETER Wordlist
    Path to a wordlist. Default: <Root>\wordlists\rockyou.txt.

.PARAMETER MaxDigits
    Longest digit only mask to try. Default 10.

.PARAMETER MaxAlnum
    Longest letters plus digits mask to try. Default 6.

.PARAMETER NoOptimized
    Disable the hashcat optimized kernel (-O). The optimized kernel is faster but limits the
    maximum password length. Turn it off if the password may be long.

.PARAMETER DictionaryOnly
    Run only the dictionary phases and skip the brute force masks.

.EXAMPLE
    .\crack.ps1 -Archive .\archive.rar

.EXAMPLE
    .\crack.ps1 -Archive C:\data\secret.7z -MaxAlnum 7 -NoOptimized
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string] $Archive,
    [string] $Root = $PSScriptRoot,
    [string] $HashcatDir,
    [string] $JohnRun,
    [string] $Wordlist,
    [int]    $MaxDigits = 10,
    [int]    $MaxAlnum  = 6,
    [switch] $NoOptimized,
    [switch] $DictionaryOnly
)

$ErrorActionPreference = 'Stop'

function Fail($msg) { Write-Host "[error] $msg" -ForegroundColor Red; exit 1 }
function Info($msg) { Write-Host "[*] $msg" -ForegroundColor Cyan }
function Good($msg) { Write-Host "[+] $msg" -ForegroundColor Green }
function Warn($msg) { Write-Host "[!] $msg" -ForegroundColor Yellow }

# --- resolve inputs ---------------------------------------------------------
if (-not (Test-Path -LiteralPath $Archive)) { Fail "archive not found: $Archive" }
$Archive = (Resolve-Path -LiteralPath $Archive).Path
$ext = [IO.Path]::GetExtension($Archive).ToLowerInvariant()
if ($ext -notin '.rar', '.zip', '.7z') { Fail "unsupported archive type: $ext (use .rar, .zip or .7z)" }

if (-not $HashcatDir) { $HashcatDir = Join-Path $Root 'tools\hashcat' }
if (-not $Wordlist)   { $Wordlist   = Join-Path $Root 'wordlists\rockyou.txt' }

$hashcat = Join-Path $HashcatDir 'hashcat.exe'
if (-not (Test-Path $hashcat)) {
    $found = Get-ChildItem (Join-Path $Root 'tools') -Recurse -Filter 'hashcat.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($found) { $hashcat = $found.FullName; $HashcatDir = $found.DirectoryName }
}
if (-not (Test-Path $hashcat)) { Fail "hashcat.exe not found. Run setup.ps1 first." }

# the *2john extractors live together in John's run\ folder
if (-not $JohnRun) {
    $anyJohn = Get-ChildItem (Join-Path $Root 'tools') -Recurse -Filter 'rar2john.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($anyJohn) { $JohnRun = $anyJohn.DirectoryName }
}
if (-not $JohnRun -or -not (Test-Path $JohnRun)) { Fail "John the Ripper tools not found. Run setup.ps1 first." }

function Find-Perl {
    $p = Get-Command perl -ErrorAction SilentlyContinue
    if ($p) { return $p.Source }
    foreach ($c in @('C:\Program Files\Git\usr\bin\perl.exe', 'C:\Program Files (x86)\Git\usr\bin\perl.exe')) {
        if (Test-Path $c) { return $c }
    }
    return $null
}

# --- work area --------------------------------------------------------------
$work = Join-Path $Root 'work'
New-Item -ItemType Directory -Force -Path $work | Out-Null
$hashFile = Join-Path $work 'hash.txt'
$potFile  = Join-Path $work 'found.potfile'
$outFile  = Join-Path $work 'cracked.txt'
Remove-Item $outFile -ErrorAction SilentlyContinue

# --- extract the hash (reads only the header, never the contents) -----------
Info "Extracting hash from: $Archive ($ext)"
switch ($ext) {
    '.rar' { $raw = & (Join-Path $JohnRun 'rar2john.exe') $Archive 2>$null }
    '.zip' { $raw = & (Join-Path $JohnRun 'zip2john.exe') $Archive 2>$null }
    '.7z'  {
        $perl = Find-Perl
        if (-not $perl) { Fail "7z needs Perl for 7z2john.pl. Install Git for Windows or Strawberry Perl." }
        $pl = Join-Path $JohnRun '7z2john.pl'
        if (-not (Test-Path $pl)) { Fail "7z2john.pl not found in $JohnRun" }
        $raw = & $perl $pl $Archive 2>$null
    }
}
$text = ($raw -join "`n")

# pull the hash token and map it to a hashcat mode
$patterns = @(
    @{ rx = '\$zip2\$.*?\$\/zip2\$';     mode = 13600 },
    @{ rx = '\$pkzip2\$.*?\$\/pkzip2\$'; mode = 17200 },
    @{ rx = '\$7z\$[^\s:]*';             mode = 11600 },
    @{ rx = '\$rar5\$[^\s:]*';           mode = 13000 },
    @{ rx = '\$RAR3\$\*0\*[^\s:]*';      mode = 12500 },
    @{ rx = '\$RAR3\$\*1\*[^\s:]*';      mode = 23700 }
)
$hash = $null; $mode = $null
foreach ($p in $patterns) {
    $m = [regex]::Match($text, $p.rx)
    if ($m.Success) { $hash = $m.Value; $mode = $p.mode; break }
}
if (-not $hash) { Fail "could not extract a hash. Is the archive password protected and a supported type?" }
if ($mode -eq 17200) { Warn "legacy PKZIP detected; if mode 17200 does not match try 17210/17220/17225/17230 by hand" }

Set-Content -LiteralPath $hashFile -Value $hash -Encoding ascii -NoNewline
Good "Hash extracted. hashcat mode: $mode"

# --- build the attack plan --------------------------------------------------
$common = @('-m', "$mode", '-w', '3', '--status', '--status-timer', '30',
            '--potfile-path', $potFile, '-o', $outFile, '--outfile-format', '2')
if (-not $NoOptimized) { $common += '-O' }

$rules = Join-Path $HashcatDir 'rules\best64.rule'

# each phase: name, options (before the hash), positional (wordlist or mask)
$phases = @()
if (Test-Path $Wordlist) {
    $phases += ,@('dictionary',            @('-a','0'),             $Wordlist)
    if (Test-Path $rules) {
        $phases += ,@('dictionary+best64', @('-a','0','-r',$rules), $Wordlist)
    }
} else {
    Warn "wordlist not found ($Wordlist); skipping dictionary phases"
}

if (-not $DictionaryOnly) {
    $phases += ,@("digits 1..$MaxDigits",
                  @('-a','3','--increment','--increment-min','1','--increment-max',"$MaxDigits"),
                  ('?d' * $MaxDigits))
    $phases += ,@("lower+digit 1..$MaxAlnum",
                  @('-a','3','-1','?l?d','--increment','--increment-min','1','--increment-max',"$MaxAlnum"),
                  ('?1' * $MaxAlnum))
    $alnumMax = [Math]::Max(1, $MaxAlnum - 1)
    $phases += ,@("letters+digits 1..$alnumMax",
                  @('-a','3','-1','?l?u?d','--increment','--increment-min','1','--increment-max',"$alnumMax"),
                  ('?1' * $alnumMax))
}

# --- run ---------------------------------------------------------------------
function Test-Cracked {
    return (Test-Path $potFile) -and (((Get-Content $potFile -ErrorAction SilentlyContinue | Measure-Object -Line).Lines) -ge 1)
}

Push-Location $HashcatDir
try {
    foreach ($p in $phases) {
        if (Test-Cracked) { break }
        $name = $p[0]; $opts = $p[1]; $pos = $p[2]
        Info "Phase: $name"
        # IMPORTANT: the hash file must come before the wordlist/mask in the argument order.
        & $hashcat @common @opts $hashFile $pos
        if (Test-Cracked) { break }
    }
}
finally { Pop-Location }

# --- report ------------------------------------------------------------------
Write-Host ""
if (Test-Cracked) {
    $pw = if (Test-Path $outFile) { (Get-Content $outFile -Raw).TrimEnd("`r","`n") }
          else { ((Get-Content $potFile -Raw) -split ':')[-1].TrimEnd("`r","`n") }
    Good "PASSWORD FOUND: $pw"
    Write-Host "    (also saved to: $outFile)"
    exit 0
} else {
    Warn "Password not found with the current plan."
    Write-Host "    Try: larger wordlist, bigger masks (-MaxAlnum 7), or -NoOptimized for long passwords."
    exit 2
}
