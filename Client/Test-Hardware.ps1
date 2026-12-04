# Standalone Intune requirement/detection script. Tokens are filled at build time.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$expectedOEM = '__OEM__'
$expectedIds = @('__IDS__'.Split(','))
$expectedVersion = '__VERSION__'
$purpose = '__PURPOSE__'
function Convert-BIOSVersion {
    param([string]$Text)
    if ($Text -match '(?i)Ver\.?\s*(\d+(?:\.\d+){1,3})') { $Text = $Matches[1] }
    if ($Text -notmatch '^\d+(?:\.\d+){1,3}$') { throw 'Unsupported BIOS version format.' }
    $parts = @($Text.Split('.') | ForEach-Object { [int]$_ })
    while ($parts.Count -lt 4) { $parts += 0 }
    return [version]($parts -join '.')
}
try {
    $cs = Get-CimInstance Win32_ComputerSystem -OperationTimeoutSec 20
    $oem = if ($cs.Manufacturer -match '^(HP|HP Inc\.?|Hewlett-Packard.*)$') { 'HP' } elseif ($cs.Manufacturer -match '^Dell') { 'Dell' } else { '' }
    $ids = if ($oem -eq 'Dell') { @(([string]$cs.SystemSKUNumber).Trim().ToUpperInvariant()) } else {
        @(Get-CimInstance Win32_BaseBoard -OperationTimeoutSec 20 | ForEach-Object { ([string]$_.Product).Trim().ToUpperInvariant() })
    }
    $matches = $oem -eq $expectedOEM -and @($ids | Where-Object { $expectedIds -contains $_ }).Count -gt 0
    if ($purpose -eq 'Requirement') {
        if ($matches) { Write-Output 'True' } else { Write-Output 'False' }
        exit 0
    }
    if (-not $matches) { exit 1 }
    $actual = (Get-CimInstance Win32_BIOS -OperationTimeoutSec 20).SMBIOSBIOSVersion
    if ((Convert-BIOSVersion $actual) -lt (Convert-BIOSVersion $expectedVersion)) { exit 1 }
    # Do not report success while our own BitLocker recovery is still pending.
    $stateFile = Join-Path $env:ProgramData ('IntuneBiosManager\State\' + $expectedOEM + '-' + ($expectedIds -join '-') + '.json')
    if (Test-Path -LiteralPath $stateFile) {
        $state = Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json
        if ($state.SuspendedByUs) {
            $drive = (Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 20).SystemDrive
            if ((Get-BitLockerVolume -MountPoint $drive -ErrorAction Stop).ProtectionStatus -ne 'On') { exit 1 }
        }
    }
    Write-Output "BIOS $actual detected"
    exit 0
} catch { exit 1 }
