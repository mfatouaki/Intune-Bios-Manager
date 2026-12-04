<# Intune SYSTEM entry point. The IME owns restart (return 3010).
   A SYSTEM startup task verifies the actual BIOS and resumes ONLY BitLocker
   suspended by this package. No network call. #>
[CmdletBinding()]
param([switch]$CheckOnly)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'IntuneBios.Client.psm1') -Force
Import-Module (Join-Path $PSScriptRoot 'IntuneBios.HPBIOS.psm1') -Force
Import-Module (Join-Path $PSScriptRoot 'IntuneBios.DellBIOS.psm1') -Force
$manifest = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'Content\OSDPackage.json') -Raw | ConvertFrom-Json
$settings = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'InstallConfig.json') -Raw | ConvertFrom-Json
$plan = $null
$password = $null
$lock = $null
try {
    Assert-OSDClientAdministrator
    $hardware = Get-OSDClientHardware
    if ($hardware.OEM -ne $manifest.OEM -or @($hardware.PlatformIds | Where-Object { $manifest.PlatformIds -contains $_ }).Count -eq 0) { throw 'Package does not match this device. No firmware utility was launched.' }
    $root = Join-Path $env:ProgramData 'IntuneBiosManager'
    New-Item -Path $root -ItemType Directory -Force | Out-Null
    # State and startup scripts run as SYSTEM: no write access for ordinary users.
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in @('S-1-5-18','S-1-5-32-544')) {
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule ([Security.Principal.SecurityIdentifier]$sid), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
    }
    Set-Acl -LiteralPath $root -AclObject $acl
    $lock = [IO.File]::Open((Join-Path $root 'Install.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
    $key = $manifest.OEM + '-' + (@($manifest.PlatformIds) -join '-')
    $stateDir = Join-Path $root 'State'
    New-Item -Path $stateDir -ItemType Directory -Force | Out-Null
    $statePath = Join-Path $stateDir ($key + '.json')
    $state = [ordered]@{ OEM=$manifest.OEM; PlatformIds=@($manifest.PlatformIds); TargetVersion=$manifest.Version; SuspendedByUs=$false; Phase='Checking'; LastError=$null }
    if (Test-Path -LiteralPath $statePath) {
        $previous = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
        # Never overwrite ownership of a still pending/unknown firmware operation.
        if ($previous.Phase -in @('Flashing','PendingRestart','FailedOrUnknown') -and (ConvertTo-OSDBIOSVersion $hardware.BIOSVersion) -lt (ConvertTo-OSDBIOSVersion $previous.TargetVersion)) {
            if ($previous.Phase -eq 'PendingRestart') { exit 3010 }
            throw 'A previous flash has an unknown result. Inspect device logs before retrying.'
        }
        if (-not $CheckOnly -and $previous.SuspendedByUs -and (ConvertTo-OSDBIOSVersion $hardware.BIOSVersion) -ge (ConvertTo-OSDBIOSVersion $previous.TargetVersion)) {
            & (Join-Path $root 'Verify-BIOS.ps1') -StatePath $statePath
        }
    }
    $logDir = Join-Path $root 'Logs'
    New-Item -Path $logDir -ItemType Directory -Force | Out-Null
    $logPath = Join-Path $logDir ($key + '.log')
    $logger = { param($Message,$Severity) Add-Content -LiteralPath $logPath -Value "$(Get-Date -Format o) [$Severity] $Message"; Write-Host $Message }.GetNewClosure()
    if ($manifest.OEM -eq 'HP') {
        $policy = Get-OSDHPBIOSPolicy (Join-Path $PSScriptRoot 'HPBIOSPolicy.json')
        $passwordPath = Join-Path $root 'Secrets\HPPassword.bin'
        if (-not (Test-Path -LiteralPath $passwordPath -PathType Leaf)) { $passwordPath = $null }
        $plan = Get-OSDHPBIOSUpdatePlan -ContentPath (Join-Path $PSScriptRoot 'Content') -Policy $policy -PasswordPath $passwordPath -Logger $logger
        if ($plan.ShouldUpdate -and $settings.PasswordRequired -and -not $passwordPath) { throw 'Provision the actual encrypted HP password BIN on the device before installing.' }
    } else {
        $policy = Get-OSDDellBIOSPolicy (Join-Path $PSScriptRoot 'DellBIOSPolicy.json')
        $plan = Get-OSDDellBIOSPlan -ContentPath (Join-Path $PSScriptRoot 'Content') -Policy $policy
        if ($plan.ShouldUpdate) {
            $secretPath = Join-Path $root 'Secrets\DellPassword.dpapi'
            if (Test-Path -LiteralPath $secretPath -PathType Leaf) {
                Add-Type -AssemblyName System.Security
                $bytes = [Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($secretPath), $null, [Security.Cryptography.DataProtectionScope]::LocalMachine)
                try { $password = [Text.Encoding]::UTF8.GetString($bytes) } finally { [Array]::Clear($bytes, 0, $bytes.Length) }
            } elseif ($settings.PasswordRequired) { throw 'Provision the actual Dell BIOS password on the device before installing.' }
        }
    }
    if ($CheckOnly) { Write-Output "Hardware/content checks passed; update required=$($plan.ShouldUpdate). No firmware, BitLocker or scheduled-task changes."; exit 0 }
    if (-not $plan.ShouldUpdate) { & $logger 'BIOS is already equal or newer. No downgrade.' 1; exit 0 }
    # Persist a verifier independent of IME package cache lifetime.
    foreach ($file in @('Verify-BIOS.ps1','IntuneBios.Client.psm1','IntuneBios.HPBIOS.psm1','IntuneBios.DellBIOS.psm1')) {
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot $file) -Destination (Join-Path $root $file) -Force
    }
    $state | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $statePath -Encoding UTF8
    $action = New-ScheduledTaskAction -Execute "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + (Join-Path $root 'Verify-BIOS.ps1') + '" -StatePath "' + $statePath + '"')
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $taskSettings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -StartWhenAvailable
    Register-ScheduledTask -TaskName ('IntuneBiosManager-Verify-' + $key) -Action $action -Trigger $trigger -Principal $principal -Settings $taskSettings -Force | Out-Null
    $onSuspension = {
        param($Suspended)
        $state.SuspendedByUs = [bool]$Suspended
        $state.Phase = 'Flashing'
        $state | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $statePath -Encoding UTF8
    }.GetNewClosure()
    if ($manifest.OEM -eq 'HP') { $result = Invoke-OSDHPBIOSUpdate -Plan $plan -Policy $policy -Logger $logger -OnSuspension $onSuspension -Confirm:$false }
    else { $result = Invoke-OSDDellBIOSUpdate -Plan $plan -Policy $policy -Logger $logger -OnSuspension $onSuspension -Password $password -Confirm:$false }
    $state.SuspendedByUs = [bool]$result.SuspendedByUs
    $state.Phase = if ($result.Staged) { 'PendingRestart' } else { 'Verified' }
    $state | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $statePath -Encoding UTF8
    if ($result.Staged) { & $logger 'BIOS staged. Returning 3010: Intune/user manages restart.' 1; exit 3010 }
    & (Join-Path $root 'Verify-BIOS.ps1') -StatePath $statePath
    exit 0
} catch {
    if ($null -ne $plan -and (Get-Variable state -ErrorAction SilentlyContinue) -and $state.Phase -eq 'Flashing') {
        $state.Phase = 'FailedOrUnknown'; $state.LastError = 'Firmware result unknown; inspect vendor logs. No forced reboot.'
        $state | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $statePath -Encoding UTF8
    }
    Write-Error $_.Exception.Message
    exit 1
} finally { $password = $null; if ($null -ne $lock) { $lock.Dispose() } }
