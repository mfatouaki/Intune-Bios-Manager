<# Build only by default. Automatic discovery uses HP/Dell endpoints directly.
   Neither mode flashes this computer. Publication and pilot assignment are explicit. #>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$ConfigPath,
    [ValidateSet('Automatic','Manual')][string]$Mode = 'Automatic',
    [string]$Model,
    [string]$Version,
    [string]$SourcePath,
    [string]$DownloadUrl,
    [string]$SHA256,
    [string]$FirmwareFamily = '',
    [switch]$DiscoveryOnly,
    [switch]$Publish,
    [switch]$AssignPilot
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if (-not $ConfigPath) { $ConfigPath = Join-Path $root 'Config\BuildConfig.json' }
Import-Module (Join-Path $root 'Modules\IntuneBios.Build.psm1') -Force
Import-Module (Join-Path $root 'Modules\Common\IntuneBios.Common.psm1')
Import-Module (Join-Path $root 'Modules\Providers\HP\IntuneBios.HP.psm1')
Import-Module (Join-Path $root 'Modules\Providers\Dell\IntuneBios.Dell.psm1')
Import-Module (Join-Path $root 'Modules\IntuneBios.Graph.psm1')
$log = $null; $work = $null; $lock = $null; $results = @(); $success = $false
try {
    $config = Read-IBConfiguration $ConfigPath
    if ($AssignPilot -and -not $Publish) { throw 'Use -Publish with -AssignPilot.' }
    if ($DiscoveryOnly -and $Publish) { throw 'DiscoveryOnly cannot publish.' }
    $models = @($config.Models | Where-Object { $_.Enabled -and (-not $Model -or $_.Key -eq $Model) })
    if ($models.Count -eq 0) { throw 'No enabled matching model. Use its Key from BuildConfig.json.' }
    if ($Mode -eq 'Manual') {
        if ($models.Count -ne 1 -or $Version -notmatch '^\d+(\.\d+){1,3}$' -or ([bool]$SourcePath -eq [bool]$DownloadUrl)) { throw 'Manual: select one -Model, numeric -Version and exactly one -SourcePath or -DownloadUrl.' }
        if ($FirmwareFamily -and $FirmwareFamily -notmatch '^[A-Za-z0-9_-]+$') { throw 'Invalid FirmwareFamily.' }
        if ($SHA256 -and $SHA256 -notmatch '^[a-fA-F0-9]{64}$') { throw 'Invalid SHA256.' }
        if ($SourcePath) { $SourcePath = (Resolve-Path -LiteralPath $SourcePath -ErrorAction Stop).ProviderPath }
        else { Assert-OSDHttpsUri $DownloadUrl $config.Providers.($models[0].OEM).AllowedHosts | Out-Null }
    } elseif ($Version -or $SourcePath -or $DownloadUrl -or $SHA256 -or $FirmwareFamily) { throw 'Source/version parameters belong to Manual mode.' }
    if ($WhatIfPreference) { Write-Host "Would discover/build $Mode BIOS for: $($models.Key -join ', '). No download or publication performed."; exit 0 }
    $log = New-OSDLogSession (Join-Path $config.OutputPath 'Logs')
    Remove-OSDExpiredBuildLogs -Directory (Join-Path $config.OutputPath 'Logs') -RetentionDays $config.LoggingRetentionDays -LogSession $log | Out-Null
    Write-OSDLog $log "Intune BIOS build: $Mode. Models: $($models.Key -join ', ')."
    $lock = [IO.File]::Open((Join-Path $config.OutputPath 'Build.lock'),'OpenOrCreate','ReadWrite','None')
    $temp = Join-Path $config.OutputPath 'Temp'
    New-Item -Path $temp -ItemType Directory -Force | Out-Null
    $work = Join-Path $temp ([guid]::NewGuid().ToString('N').Substring(0,8))
    New-Item -Path $work -ItemType Directory | Out-Null
    $dellCatalogs = $null
    foreach ($entry in $models) {
        $unit = Join-Path $work $entry.Key
        New-Item -Path $unit -ItemType Directory | Out-Null
        try {
            $os = [pscustomobject]@{Label="Windows 11 $($entry.OSRelease)";Major=11;Release=$entry.OSRelease;Architecture='x64'}
            if ($Mode -eq 'Automatic') {
                if ($entry.OEM -eq 'HP') { $candidate = Get-OSDHPBIOSPackage $config $entry $os $unit $log }
                else {
                    if ($null -eq $dellCatalogs) { $dellCatalogs = Get-OSDDellCatalogs $config $work $log }
                    $candidate = Get-OSDDellBIOSPackage $dellCatalogs.BIOSIndex $config $entry $unit $log
                }
            } else {
                $candidate = [pscustomobject]@{OEM=$entry.OEM;Type='BIOS';Version=$Version;SoftPaqId='ManualBIOS';Url=if ($DownloadUrl) {$DownloadUrl} else {'Local file'};ReleaseDate=(Get-Date -Format 'yyyy-MM-dd');ExpectedSize=0L;SHA256=$SHA256;FirmwareFamily=$FirmwareFamily;PlatformIds=@($entry.PlatformIds);Format='exe'}
            }
            if ($candidate.Version -notmatch '^\d+(\.\d+){1,3}$') { throw 'BIOS version is incompatible with numeric detection.' }
            Write-OSDLog $log "$($entry.Key): BIOS $($candidate.Version), $($candidate.SoftPaqId)."
            if ($DiscoveryOnly) { $results += [pscustomobject]@{Model=$entry.Key;Status='Discovered';Candidate=$candidate}; continue }
            $directory = Join-Path (Join-Path (Join-Path $config.OutputPath 'Packages') $entry.Key) $candidate.Version
            $existing = Join-Path $directory 'Package.json'
            if (Test-Path -LiteralPath $directory) {
                $meta = Get-Content -LiteralPath $existing -Raw | ConvertFrom-Json
                if ($meta.OEM -ne $entry.OEM -or $meta.Model -ne $entry.Model -or $meta.Version -ne $candidate.Version -or ($meta.PlatformIds -join ',') -ne ($entry.PlatformIds -join ',')) { throw 'Existing package identity differs. Choose a new output directory.' }
                if ($Mode -eq 'Manual' -and $SourcePath -and (Get-OSDFileSHA256 $SourcePath) -ne $meta.SourceSHA256) { throw 'Same-version manual source differs from prepared package.' }
                if (($candidate.SHA256 -and $candidate.SHA256 -ine $meta.SourceSHA256) -or ($DownloadUrl -and $DownloadUrl -ne $meta.Source)) { throw 'Same-version source changed. Existing package was retained.' }
                if (-not (Test-Path -LiteralPath (Join-Path $directory 'Win32\Install-BIOS.intunewin'))) { throw 'Incomplete previous build. Remove this version directory after inspection and retry.' }
                Write-OSDLog $log 'Reusing existing prepared version.'
            } else {
                if ($Mode -eq 'Manual' -and $SourcePath) { $content = Expand-IBManualBIOS $config $candidate $SourcePath $unit $log }
                elseif ($entry.OEM -eq 'HP') { $content = Expand-OSDHPSoftPaq $config $candidate $unit $log }
                else { $content = Expand-OSDDellPackage $config $candidate $unit $log }
                $identity = [pscustomobject]@{Type='BIOS';OEM=$entry.OEM;Model=$entry.Model;PlatformIds=@($entry.PlatformIds);OS=$os}
                New-OSDContentManifest $identity $candidate $content -LogSession $log | Out-Null
                New-Item -Path $directory -ItemType Directory -Force | Out-Null
                $meta = New-IBClientBundle $entry $candidate $content $directory $config
                $utility = Join-Path $root 'Tools\IntuneWinAppUtil.exe'
                $sig = Get-AuthenticodeSignature -LiteralPath $utility
                if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') { throw 'IntuneWinAppUtil must have a valid Microsoft signature.' }
                $win32 = Join-Path $directory 'Win32'
                New-Item -Path $win32 -ItemType Directory | Out-Null
                $packed = Invoke-OSDProcess -FilePath $utility -Arguments @('-c',(Join-Path $directory 'Source'),'-s','Install-BIOS.ps1','-o',$win32,'-q') -WorkingDirectory $directory -TimeoutSeconds $config.Timeouts.ExtractionSeconds -LogSession $log
                if ($packed.ExitCode -ne 0 -or -not (Test-Path -LiteralPath (Join-Path $win32 'Install-BIOS.intunewin'))) { throw "Intune packaging failed: $($packed.ExitCode)." }
            }
            $published = if ($Publish) { Publish-IBPackage $config $directory -AssignPilot:$AssignPilot -Confirm:$false } else { $null }
            $results += [pscustomobject]@{Model=$entry.Key;Version=$candidate.Version;Status=if ($Publish) {'Published'} else {'Prepared'};Directory=$directory;Intune=$published}
        } catch { Write-OSDLog $log "$($entry.Key): $($_.Exception.Message)" Error; $results += [pscustomobject]@{Model=$entry.Key;Status='Failed';Error=$_.Exception.Message} }
    }
    $success = @($results | Where-Object Status -eq 'Failed').Count -eq 0
} catch { if ($log) {Write-OSDLog $log $_.Exception.Message Error}; Write-Host "BUILD FAILED: $($_.Exception.Message)" }
finally {
    if ($lock) { $lock.Dispose() }
    if ($log) { @{Success=$success;Mode=$Mode;Results=$results;Staging=$work} | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $log.SummaryPath -Encoding UTF8 }
    if ($success -and $work) {
        $parent = [IO.Path]::GetFullPath((Join-Path $config.OutputPath 'Temp')).TrimEnd('\')+'\'
        if ([IO.Path]::GetFullPath($work).StartsWith($parent,[StringComparison]::OrdinalIgnoreCase)) { Remove-Item -LiteralPath $work -Recurse -Force }
    }
}
if ($success) { $results | Format-Table Model,Version,Status,Directory -AutoSize; exit 0 } else { exit 1 }
