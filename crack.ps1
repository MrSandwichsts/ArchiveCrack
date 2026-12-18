<#
.SYNOPSIS
    ArchiveCrack: GPU password recovery for RAR archives, built on hashcat and John the Ripper.

.DESCRIPTION
    Extracts the password verifier from a RAR archive header with rar2john, detects the
    hashcat mode automatically (RAR3 hp = 12500, RAR5 = 13000), then runs a staged attack
    (dictionary, dictionary plus rules, then masks) and stops the moment the password is found.

    The tool never opens, lists or extracts the files inside the archive. It only tests
    password candidates against the small verifier block from the header.

    Use this only on archives you own or are explicitly authorized to test.

.PARAMETER Archive
    Path to the .rar file whose password you want to recover.

.PARAMETER Root
    Project root that holds tools\ and wordlists\. Defaults to the script folder.

.PARAMETER HashcatDir
    Folder with hashcat.exe. Default: <Root>\tools\hashcat.

.PARAMETER Rar2John
    Path to rar2john.exe. Default: autodetected under <Root>\tools.

.PARAMETER Wordlist
    Path to a wordlist. Default: <Root>\wordlists\rockyou.txt.

.PARAMETER MaxDigits
    Longest digit only mask to try. Default 10.

.PARAMETER MaxAlnum
    Longest letters plus digits mask to try. Default 6.

.PARAMETER NoOptimized
    Disable the hashcat optimized kernel (-O). The optimized kernel is faster but limits the
    maximum password length (about 20 for mode 12500). Turn it off if the password may be longer.

.PARAMETER DictionaryOnly
    Run only the dictionary phases and skip the brute force masks.

.EXAMPLE
    .\crack.ps1 -Archive .\archive.rar

.EXAMPLE
    .\crack.ps1 -Archive C:\data\backup.rar -MaxAlnum 7 -NoOptimized
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string] $Archive,
    [string] $Root = $PSScriptRoot,
    [string] $HashcatDir,
    [string] $Rar2John,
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

# --- resolve inputs ---------------------------------------------------------
if (-not (Test-Path -LiteralPath $Archive)) { Fail "archive not found: $Archive" }
$Archive = (Resolve-Path -LiteralPath $Archive).Path

if (-not $HashcatDir) { $HashcatDir = Join-Path $Root 'tools\hashcat' }
if (-not $Wordlist)   { $Wordlist   = Join-Path $Root 'wordlists\rockyou.txt' }

$hashcat = Join-Path $HashcatDir 'hashcat.exe'
if (-not (Test-Path $hashcat)) {
    $found = Get-ChildItem (Join-Path $Root 'tools') -Recurse -Filter 'hashcat.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($found) { $hashcat = $found.FullName; $HashcatDir = $found.DirectoryName }
}
if (-not (Test-Path $hashcat)) { Fail "hashcat.exe not found. Run setup.ps1 first." }

if (-not $Rar2John) {
    $found = Get-ChildItem (Join-Path $Root 'tools') -Recurse -Filter 'rar2john.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($found) { $Rar2John = $found.FullName }
}
if (-not $Rar2John -or -not (Test-Path $Rar2John)) { Fail "rar2john.exe not found. Run setup.ps1 first." }

# --- work area --------------------------------------------------------------
$work = Join-Path $Root 'work'
New-Item -ItemType Directory -Force -Path $work | Out-Null
$hashFile = Join-Path $work 'hash.txt'
$potFile  = Join-Path $work 'found.potfile'
$outFile  = Join-Path $work 'cracked.txt'
Remove-Item $outFile -ErrorAction SilentlyContinue

# --- extract the hash (reads only the header, never the contents) -----------
Info "Extracting hash from: $Archive"
$raw = & $Rar2John $Archive 2>$null
$match = [regex]::Match(($raw -join "`n"), '\$(RAR3|rar5)\$[^\s:]*')
if (-not $match.Success) { Fail "could not extract a RAR hash. Is the archive password protected?" }
$hash = $match.Value
Set-Content -LiteralPath $hashFile -Value $hash -Encoding ascii -NoNewline

$mode = if ($hash -like '$RAR3$*') { 12500 } else { 13000 }
Good "Hash extracted. hashcat mode: $mode ($(if ($mode -eq 12500) {'RAR3'} else {'RAR5'}))"

# --- build the attack plan --------------------------------------------------
$common = @('-m', "$mode", '-w', '3', '--status', '--status-timer', '30',
            '--potfile-path', $potFile, '-o', $outFile, '--outfile-format', '2')
if (-not $NoOptimized) { $common += '-O' }

$rules = Join-Path $HashcatDir 'rules\best64.rule'

# each phase: name, options (before the hash), positional (wordlist or mask)
$phases = @()
if (Test-Path $Wordlist) {
    $phases += ,@('dictionary',            @('-a','0'),                      $Wordlist)
    if (Test-Path $rules) {
        $phases += ,@('dictionary+best64', @('-a','0','-r',$rules),          $Wordlist)
    }
} else {
    Write-Host "[!] wordlist not found ($Wordlist); skipping dictionary phases" -ForegroundColor Yellow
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
    Write-Host "[-] Password not found with the current plan." -ForegroundColor Yellow
    Write-Host "    Try: larger wordlist, bigger masks (-MaxAlnum 7), or -NoOptimized for long passwords."
    exit 2
}
