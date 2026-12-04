<# Metadata-only worker. A fresh process isolates HPCMSL DLLs and bounds discovery. #>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ModuleRoot,
    [Parameter(Mandatory)][ValidatePattern('^\d+\.\d+\.\d+(?:\.\d+)?$')][string]$ModuleVersion,
    [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{4}$')][string]$Platform,
    [Parameter(Mandatory)][ValidateSet('win10', 'win11')][string]$OS,
    [Parameter(Mandatory)][ValidatePattern('^(\d{2}H[12]|\d{4})$')][string]$OSVersion,
    [Parameter(Mandatory)][string]$CachePath,
    [Parameter(Mandatory)][string]$ReferenceUrl
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try {
    if (-not [Environment]::Is64BitProcess) { throw 'HPCMSL discovery requires 64-bit Windows PowerShell.' }
    $root = [IO.Path]::GetFullPath($ModuleRoot)
    if ($root -match '^\\\\') { throw 'Copy HPCMSL and its dependencies to a local module folder before running.' }
    $manifest = Join-Path $root "HPCMSL\$ModuleVersion\HPCMSL.psd1"
    if (-not (Test-Path -LiteralPath $manifest -PathType Leaf)) { throw "Bundled HPCMSL $ModuleVersion was not found. No Internet module installation will be attempted." }
    $env:PSModulePath = "$root;$env:PSModulePath"
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    New-Item -Path $CachePath -ItemType Directory -Force -ErrorAction Stop | Out-Null
    Set-Location -LiteralPath $CachePath
    Import-Module $manifest -ErrorAction Stop -WarningAction SilentlyContinue
    # ReferenceUrl is explicit: CMSL does not try a second API or unrelated domain.
    # MaxRetries governs shared-file locks, not HTTP retries. The parent bounds this worker.
    $records = @(Get-HPSoftpaqList -Platform $Platform -Os $OS -OsVer $OSVersion -Bitness '64' -Category BIOS -ReferenceUrl $ReferenceUrl -CacheDir $CachePath -MaxRetries 1 -AddHttps -Quiet -ErrorAction Stop)
    $output = @($records | Select-Object Id, Name, Version, Url, ReleaseDate, Size)
    ConvertTo-Json -InputObject $output -Depth 6 -Compress
    exit 0
} catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }

