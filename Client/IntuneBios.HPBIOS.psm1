# HP BIOS installation adapter for Intune.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'IntuneBios.Client.psm1') -ErrorAction Stop

function Get-OSDHPBIOSPolicy {
    [CmdletBinding()]
    param([string]$Path = (Join-Path $PSScriptRoot 'HPBIOSPolicy.json'))
    $policy = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    if ([int]$policy.SchemaVersion -ne 1 -or [int]$policy.MinimumBatteryPercent -lt 0 -or [int]$policy.MinimumBatteryPercent -gt 100 -or
        [int]$policy.BitLockerSuspendReboots -notin @(1, 2, 3) -or [int]$policy.UpdaterTimeoutSeconds -lt 60 -or [int]$policy.UpdaterTimeoutSeconds -gt 3600) { throw 'Invalid HP BIOS safety policy.' }
    if (@($policy.Tools).Count -eq 0) { throw 'No HP BIOS tool profile was configured.' }
    foreach ($tool in $policy.Tools) {
        if ([string]$tool.FileName -notmatch '^HP(?:FirmwareUpdRec|BIOSUPDREC)64\.exe$' -or $tool.ImageSelection -ne 'SingleBinBesideUtility' -or
            @($tool.SuccessCodes).Count -eq 0 -or @($tool.SuccessCodes | Where-Object { $_ -notin @(0, 3010) }).Count -gt 0) { throw 'Unsupported HP tool profile. Codes 1 and 2 must not be treated as successes.' }
        if (@($tool.Arguments | Where-Object { $_ -notin @('-s', '-r') }).Count -gt 0 -or @($tool.Arguments) -notcontains '-s' -or @($tool.Arguments) -notcontains '-r') { throw 'Only silent/no-auto-reboot HP tool profiles are allowed; no downgrade/force or BitLocker bypass switches.' }
        if (@($tool.NoChangeCodes | Where-Object { $_ -ne 282 }).Count -gt 0) { throw 'Only the verified-current-version check for HP code 282 is supported as a no-change result.' }
        $versions = @(Get-OSDClientProperty $tool VerifiedFileVersions @())
        if (@($versions | Where-Object { $_ -notmatch '^\d+\.\d+\.\d+\.\d+$' }).Count -gt 0) { throw 'Configured updater file versions must use the format major.minor.build.revision. Leave the list empty to disable version pinning.' }
    }
    return $policy
}

function Assert-OSDHPFullWindows {
    if (-not [Environment]::Is64BitProcess -or (Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\MiniNT')) { throw 'HP BIOS updates require 64-bit PowerShell in full Windows.' }
}

function Get-OSDHPFlashUtilityVersion {
    param([Parameter(Mandatory)][string]$Path)
    return [string](Get-Item -LiteralPath $Path -ErrorAction Stop).VersionInfo.FileVersion
}

function Get-OSDHPBIOSUpdatePlan {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$ContentPath, [Parameter(Mandatory)]$Policy, [string]$ExpectedVersion, [string[]]$ExpectedPlatformIds, [string]$PasswordPath, [scriptblock]$Logger)
    Assert-OSDHPFullWindows
    $hardware = Get-OSDClientHardware
    if ($hardware.OEM -ne 'HP') { throw 'This firmware updater is restricted to HP devices.' }
    $root = Assert-OSDClientLocalPath $ContentPath -Recurse
    $legacyAllowed = -not [string]::IsNullOrWhiteSpace($ExpectedVersion) -and @($ExpectedPlatformIds).Count -gt 0
    $manifest = Read-OSDClientManifest $root -Type BIOS -AllowLegacy:$legacyAllowed -Hardware $hardware
    $legacy = $null -eq $manifest
    if (-not $legacy) {
        if ($ExpectedVersion -and (ConvertTo-OSDBIOSVersion $ExpectedVersion) -ne (ConvertTo-OSDBIOSVersion $manifest.Version)) { throw 'Selected BIOS version conflicts with the downloaded manifest.' }
        if ($ExpectedPlatformIds -and @($ExpectedPlatformIds | Where-Object { $manifest.PlatformIds -contains $_ }).Count -eq 0) { throw 'Selected platform scope conflicts with the downloaded manifest.' }
        $ExpectedVersion = [string]$manifest.Version; $ExpectedPlatformIds = @($manifest.PlatformIds)
        $family = [string](Get-OSDClientProperty $manifest FirmwareFamily '')
        if ($family -and $hardware.BIOSVersion -match '^([A-Z][A-Z0-9_-]+)\s+Ver' -and $Matches[1] -ine $family) { throw 'BIOS ROM family does not match this HP device.' }
    }
    if (@($ExpectedPlatformIds).Count -eq 0 -or @($ExpectedPlatformIds | Where-Object { $_ -notmatch '^[A-Fa-f0-9]{4}$' }).Count -gt 0 -or
        @($hardware.PlatformIds | Where-Object { $ExpectedPlatformIds -contains $_ }).Count -eq 0) { throw 'BIOS platform scope does not match this device.' }
    $current = ConvertTo-OSDBIOSVersion $hardware.BIOSVersion
    $target = ConvertTo-OSDBIOSVersion $ExpectedVersion
    if ($target -le $current) {
        return [pscustomobject]@{ ShouldUpdate = $false; CurrentVersion = $hardware.BIOSVersion; TargetVersion = $ExpectedVersion; Legacy = $legacy }
    }
    $executables = @(Get-ChildItem -LiteralPath $root -Recurse -File -Filter '*.exe' -ErrorAction Stop)
    $matches = @()
    foreach ($profile in $Policy.Tools) {
        foreach ($file in @($executables | Where-Object { $_.Name -ieq $profile.FileName })) { $matches += [pscustomobject]@{ File = $file; Profile = $profile } }
    }
    if ($matches.Count -ne 1) { throw 'No uniquely supported HP flash utility was found. Add a verified utility profile rather than choosing an arbitrary executable.' }
    $utility = $matches[0].File
    Assert-OSDClientHPExecutable $utility.FullName -AllowWindowsCatalog:(-not $legacy) -Logger $Logger
    $utilityVersion = Get-OSDHPFlashUtilityVersion $utility.FullName
    $pinnedVersions = @(Get-OSDClientProperty $matches[0].Profile VerifiedFileVersions @())
    if ($pinnedVersions.Count -gt 0 -and $pinnedVersions -notcontains $utilityVersion) { throw "HP updater file version '$utilityVersion' is not allowed by the configured VerifiedFileVersions list. Leave that list empty to disable version pinning." }
    if ($null -ne $Logger) {
        $versionPolicy = if ($pinnedVersions.Count -gt 0) { 'matches the configured version list' } else { 'informational only; version pinning is disabled' }
        & $Logger "HP updater file version: '$utilityVersion' ($versionPolicy)." '1'
    }
    $bins = @(Get-ChildItem -LiteralPath $utility.DirectoryName -File -Filter '*.bin' -ErrorAction Stop)
    if ($bins.Count -ne 1 -or $bins[0].Length -eq 0) { throw 'This HP profile requires exactly one nonempty BIN beside the updater. No firmware image will be guessed.' }
    if ($PasswordPath) { $PasswordPath = Assert-OSDClientLocalPath $PasswordPath; if (-not (Test-Path -LiteralPath $PasswordPath -PathType Leaf)) { throw 'The configured BIOS password BIN is not a file.' } }
    [pscustomobject]@{
        ShouldUpdate = $true; CurrentVersion = $hardware.BIOSVersion; TargetVersion = $ExpectedVersion
        PlatformIds = @($ExpectedPlatformIds); ContentPath = $root; UtilityRelativePath = $utility.FullName.Substring($root.Length + 1)
        Profile = $matches[0].Profile; PasswordPath = $PasswordPath; Legacy = $legacy
    }
}

function Get-OSDHPSystemPowerStatus {
    [CmdletBinding()]
    param()
    if (-not ('OSDNativePowerStatus' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class OSDNativePowerStatus {
    [StructLayout(LayoutKind.Sequential)] public struct Status {
        public byte ACLineStatus, BatteryFlag, BatteryLifePercent, SystemStatusFlag;
        public uint BatteryLifeTime, BatteryFullLifeTime;
    }
    [DllImport("kernel32.dll", SetLastError=true)] public static extern bool GetSystemPowerStatus(out Status status);
}
'@
    }
    $status = New-Object OSDNativePowerStatus+Status
    if (-not [OSDNativePowerStatus]::GetSystemPowerStatus([ref]$status)) { throw 'Unable to obtain reliable AC/battery status.' }
    return $status
}

function Assert-OSDHPACPower {
    [CmdletBinding()]
    param([ValidateRange(0, 100)][int]$MinimumBatteryPercent = 50)
    $status = Get-OSDHPSystemPowerStatus
    if ($status.ACLineStatus -ne 1) { throw 'Connect AC power. Unknown AC status or battery power blocks the BIOS update.' }
    if (($status.BatteryFlag -band 128) -eq 0 -and ($status.BatteryLifePercent -eq 255 -or $status.BatteryLifePercent -lt $MinimumBatteryPercent)) { throw "Charge the battery to at least $MinimumBatteryPercent percent before updating firmware." }
}

function Assert-OSDHPBIOSPassword {
    param([string]$PasswordPath, [scriptblock]$Logger)
    if ($PasswordPath) { return }
    # Check a documented HP WMI password-setting flag, never read a password value.
    $rows = @()
    try {
        $rows = @(Get-CimInstance -Namespace 'root\HP\InstrumentedBIOS' -ClassName HP_BIOSPassword -Filter "Name='Setup Password'" -OperationTimeoutSec 20 -ErrorAction Stop)
    } catch { }
    $isSet = if ($rows.Count -eq 1) { [string](Get-OSDClientProperty $rows[0] IsSet '') } else { '' }
    if ($isSet -eq '1') { throw 'An HP BIOS setup password is configured. Provide the encrypted PasswordBin file; no plaintext password is accepted.' }
    if ($isSet -eq '0') { return }
    # Missing HP WMI is not proof that a password exists. The silent HP utility
    # enforces its own password requirement; its failure is never a success.
    $warning = 'HP WMI could not determine the setup-password state. No PasswordBin was supplied; the silent HP updater will enforce its password requirement.'
    if ($null -ne $Logger) { & $Logger $warning '2' } else { Write-Warning $warning }
}

function Invoke-OSDVolumeMethod {
    param([Parameter(Mandatory)]$Volume, [Parameter(Mandatory)][string]$Method, [hashtable]$Arguments)
    $params = @{ InputObject = $Volume; MethodName = $Method; OperationTimeoutSec = 20; ErrorAction = 'Stop' }
    if ($null -ne $Arguments) { $params.Arguments = $Arguments }
    Invoke-CimMethod @params
}

function Get-OSDBitLockerState {
    [CmdletBinding()]
    param()
    try {
        $rows = @(Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -Filter "DriveLetter='$env:SystemDrive'" -OperationTimeoutSec 20 -ErrorAction Stop)
    } catch {
        if ($_.Exception -is [Microsoft.Management.Infrastructure.CimException] -and $_.Exception.NativeErrorCode.ToString() -in @('InvalidNamespace', 'InvalidClass')) { return [pscustomobject]@{ State = 'NotAvailable'; Volume = $null } }
        throw
    }
    if ($rows.Count -ne 1) { throw 'The system drive BitLocker state could not be uniquely determined.' }
    $result = Invoke-OSDVolumeMethod $rows[0] GetProtectionStatus
    if ([uint32]$result.ReturnValue -ne 0 -or [int]$result.ProtectionStatus -notin @(0, 1)) { throw 'Unknown BitLocker protection state; firmware updating is blocked.' }
    [pscustomobject]@{ State = if ([int]$result.ProtectionStatus -eq 1) { 'On' } else { 'Off' }; Volume = $rows[0] }
}

function Suspend-OSDBitLockerForBIOS {
    [CmdletBinding(SupportsShouldProcess)]
    param([ValidateRange(1, 3)][int]$Reboots = 1)
    $state = Get-OSDBitLockerState
    if ($state.State -ne 'On') { return $false }
    if (-not $PSCmdlet.ShouldProcess($env:SystemDrive, "Suspend BitLocker for $Reboots Windows reboot(s)")) { return $false }
    $result = Invoke-OSDVolumeMethod $state.Volume DisableKeyProtectors @{ DisableCount = [uint32]$Reboots }
    if ([uint32]$result.ReturnValue -ne 0 -or (Get-OSDBitLockerState).State -ne 'Off') { throw 'BitLocker suspension was not confirmed. Firmware was not launched.' }
    return $true
}

function Resume-OSDBitLockerProtection {
    [CmdletBinding(SupportsShouldProcess)]
    param([scriptblock]$Logger)
    $state = Get-OSDBitLockerState
    if ($state.State -eq 'On') {
        if ($null -ne $Logger) { & $Logger 'BitLocker protection is already active; no resumption command is needed.' '1' }
        return $true
    }
    if ($state.State -ne 'Off' -or $null -eq $state.Volume) { throw "Cannot resume BitLocker on the system drive: protection state is '$($state.State)'." }
    if (-not $PSCmdlet.ShouldProcess($env:SystemDrive, 'Resume BitLocker protection after verified BIOS application')) { return $false }
    if ($null -ne $Logger) { & $Logger 'BIOS application is verified. Resuming BitLocker protection on the system drive.' '1' }
    $result = Invoke-OSDVolumeMethod $state.Volume EnableKeyProtectors
    if ([uint32]$result.ReturnValue -ne 0) { throw ("BitLocker EnableKeyProtectors failed: {0} (0x{0:X8}). The BIOS is verified, but protection was not resumed." -f [uint32]$result.ReturnValue) }
    $confirmed = Get-OSDBitLockerState
    if ($confirmed.State -ne 'On') { throw "BitLocker EnableKeyProtectors returned success, but protection is still '$($confirmed.State)'. The BIOS is verified; BitLocker resumption is not confirmed." }
    if ($null -ne $Logger) { & $Logger 'BitLocker resumption confirmed: system-drive protection is active.' '1' }
    return $true
}

function Resume-OSDBitLockerAfterNoChange {
    # Only called after the utility has exited and the actual target version
    # is already installed. Never resume after an unknown/partial flash result.
    param([scriptblock]$Logger)
    $null = Resume-OSDBitLockerProtection -Logger $Logger -Confirm:$false
}

function Invoke-OSDHPBIOSUpdate {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)]$Plan, [Parameter(Mandatory)]$Policy, [scriptblock]$Logger, [scriptblock]$OnSuspension)
    if (-not $Plan.ShouldUpdate) { return [pscustomobject]@{ Staged = $false; NoChange = $true; ExitCode = 0; SuspendedByUs = $false; WorkDirectory = $null } }
    Assert-OSDHPFullWindows
    Assert-OSDHPACPower $Policy.MinimumBatteryPercent
    Assert-OSDHPBIOSPassword $Plan.PasswordPath -Logger $Logger
    Get-OSDBitLockerState | Out-Null
    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Update HP BIOS $($Plan.CurrentVersion) to $($Plan.TargetVersion), with no automatic restart")) { return [pscustomobject]@{ Staged = $false; NoChange = $false; Declined = -not [bool]$WhatIfPreference; ExitCode = 0; SuspendedByUs = $false; WorkDirectory = $null } }
    Assert-OSDClientAdministrator
    $workParent = Join-Path $env:WINDIR 'Temp\IntuneBiosManager\BIOS'
    New-Item -Path $workParent -ItemType Directory -Force -ErrorAction Stop | Out-Null
    Assert-OSDClientLocalPath $workParent | Out-Null
    $lock = [IO.File]::Open((Join-Path $workParent 'HPBIOSUpdate.lock'), [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    $suspended = $false
    try {
        $work = Join-Path $workParent ([guid]::NewGuid().ToString('N'))
        New-Item -Path $work -ItemType Directory -ErrorAction Stop | Out-Null
        foreach ($item in @(Get-ChildItem -LiteralPath $Plan.ContentPath -Force -ErrorAction Stop)) { Copy-Item -LiteralPath $item.FullName -Destination $work -Recurse -ErrorAction Stop }
        Assert-OSDClientLocalPath $work -Recurse | Out-Null
        # Revalidate the working copy before a vendor executable can modify it.
        Read-OSDClientManifest $work -Type BIOS -AllowLegacy:$Plan.Legacy | Out-Null
        $utility = Join-Path $work $Plan.UtilityRelativePath
        Assert-OSDClientHPExecutable $utility -AllowWindowsCatalog:(-not $Plan.Legacy) -Logger $Logger
        $arguments = @($Plan.Profile.Arguments)
        if ($Plan.PasswordPath) { $arguments += ('-p' + $Plan.PasswordPath) }
        if ($null -ne $Logger) { & $Logger "Validated HP updater copied to $work. Utility-owned logs will be retained there. Password arguments are not logged." '1' }
        Assert-OSDHPACPower $Policy.MinimumBatteryPercent
        $suspended = Suspend-OSDBitLockerForBIOS -Reboots $Policy.BitLockerSuspendReboots -Confirm:$false
        if ($null -ne $OnSuspension) { & $OnSuspension $suspended }
        if ($null -ne $Logger) { & $Logger "BitLocker suspension performed by this script: $suspended. Launching HP updater (no automatic restart)." '1' }
        $result = Invoke-OSDClientProcess -FilePath $utility -Arguments $arguments -WorkingDirectory (Split-Path -Parent $utility) -TimeoutSeconds $Policy.UpdaterTimeoutSeconds -OutputPath (Join-Path $work 'Updater-output.log')
        if ($null -ne $Logger) { & $Logger "HP updater exit code: $($result.ExitCode)." '1' }
        if (@($Plan.Profile.SuccessCodes) -contains $result.ExitCode) { return [pscustomobject]@{ Staged = $true; NoChange = $false; ExitCode = $result.ExitCode; SuspendedByUs = $suspended; WorkDirectory = $work } }
        if (@($Plan.Profile.NoChangeCodes) -contains $result.ExitCode) {
            $current = ConvertTo-OSDBIOSVersion (Get-OSDClientHardware).BIOSVersion
            if ($current -ge (ConvertTo-OSDBIOSVersion $Plan.TargetVersion)) {
                if ($suspended) { Resume-OSDBitLockerAfterNoChange -Logger $Logger }
                return [pscustomobject]@{ Staged = $false; NoChange = $true; ExitCode = $result.ExitCode; SuspendedByUs = $false; WorkDirectory = $work }
            }
        }
        throw "HP updater did not confirm success (exit $($result.ExitCode)). Inspect '$work'. No restart will be authorized by this script."
    } catch {
        if ($suspended -and $null -ne $Logger) { & $Logger 'BitLocker was suspended before the attempt. It was not automatically resumed because partial firmware staging cannot be excluded. Inspect the updater result before restarting; suspension is limited to the configured Windows reboot count.' '3' }
        throw
    } finally { $lock.Dispose() }
}

function Confirm-OSDHPBIOSApplied {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$ExpectedVersion, [string[]]$ExpectedPlatformIds, [switch]$RequireBitLocker,
        [switch]$ResumeBitLocker, [scriptblock]$Logger)
    Assert-OSDHPFullWindows
    $hardware = Get-OSDClientHardware
    if ($hardware.OEM -ne 'HP' -or (ConvertTo-OSDBIOSVersion $hardware.BIOSVersion) -lt (ConvertTo-OSDBIOSVersion $ExpectedVersion)) { throw "BIOS update was not verified. Installed: $($hardware.BIOSVersion); expected at least: $ExpectedVersion." }
    if ($ExpectedPlatformIds -and @($hardware.PlatformIds | Where-Object { $ExpectedPlatformIds -contains $_ }).Count -eq 0) { throw 'The HP platform no longer matches the selected BIOS scope.' }
    # Read-only by default. The Intune installer requests resumption only when its BIOS step
    # suspended protection, and only AFTER the version/platform checks above.
    if ($ResumeBitLocker) {
        if (-not (Resume-OSDBitLockerProtection -Logger $Logger -Confirm:$false)) { throw 'BIOS version is verified, but BitLocker resumption was declined and is not confirmed.' }
    } elseif ($RequireBitLocker -and (Get-OSDBitLockerState).State -ne 'On') { throw 'BIOS version is verified, but BitLocker protection resumption was not confirmed. Review the protection state.' }
    return $hardware
}

Export-ModuleMember -Function Get-OSDHPBIOSPolicy, Get-OSDHPBIOSUpdatePlan, Invoke-OSDHPBIOSUpdate, Get-OSDBitLockerState, Confirm-OSDHPBIOSApplied

