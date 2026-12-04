Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Common\IntuneBios.Common.psm1')

function Read-IBConfiguration {
    param([Parameter(Mandatory)][string]$Path)
    $root = Split-Path -Parent $PSScriptRoot
    $config = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
    if ($config.SchemaVersion -ne 1) { throw 'Unsupported configuration schema.' }
    if ($config.Client.PasswordRequired -isnot [bool]) { throw 'PasswordRequired must be a JSON boolean.' }
    if ($config.LoggingRetentionDays -lt 0 -or $config.LoggingRetentionDays -gt 3650) { throw 'Invalid log retention.' }
    foreach ($name in @('HttpSeconds','DownloadSeconds','CatalogSeconds','ExtractionSeconds','HttpAttempts','GraphSeconds','UploadSeconds')) {
        if ($config.Timeouts.$name -lt 1) { throw "Invalid timeout: $name" }
    }
    if (-not [IO.Path]::IsPathRooted($config.OutputPath)) { $config.OutputPath = Join-Path $root $config.OutputPath }
    $config.OutputPath = [IO.Path]::GetFullPath($config.OutputPath)
    if (-not [IO.Path]::IsPathRooted($config.Providers.HP.ModuleRoot)) { $config.Providers.HP.ModuleRoot = Join-Path $root $config.Providers.HP.ModuleRoot }
    $config | Add-Member PackageType 'BIOS' -Force
    $keys = @{}
    foreach ($model in $config.Models) {
        if ($model.Enabled -isnot [bool] -or $model.OEM -notin @('HP','Dell') -or $model.Key -notmatch '^[A-Za-z0-9_-]+$' -or $keys.ContainsKey($model.Key)) { throw 'Invalid or duplicate model entry.' }
        $keys[$model.Key] = $true
        if ([string]::IsNullOrWhiteSpace($model.Model) -or $model.OSRelease -notmatch '^\d{2}H[12]$' -or @($model.PlatformIds).Count -eq 0) { throw "Invalid model: $($model.Key)" }
        foreach ($id in $model.PlatformIds) { if ($id -notmatch '^[A-Fa-f0-9]{4}$') { throw "Invalid platform ID: $id" } }
        $model.PlatformIds = @($model.PlatformIds | ForEach-Object { $_.ToUpperInvariant() } | Sort-Object -Unique)
    }
    return $config
}

function New-IBClientBundle {
    param([Parameter(Mandatory)]$Model,[Parameter(Mandatory)]$Candidate,[Parameter(Mandatory)][string]$Content,[Parameter(Mandatory)][string]$Directory,[Parameter(Mandatory)]$Config)
    $root = Split-Path -Parent $PSScriptRoot
    $source = Join-Path $Directory 'Source'
    New-Item -Path $source -ItemType Directory -ErrorAction Stop | Out-Null
    foreach ($file in Get-ChildItem -LiteralPath (Join-Path $root 'Client') -File) {
        if ($file.Name -ne 'Test-Hardware.ps1') { Copy-Item -LiteralPath $file.FullName -Destination $source -ErrorAction Stop }
    }
    $target = Join-Path $source 'Content'
    New-Item -Path $target -ItemType Directory -ErrorAction Stop | Out-Null
    Copy-OSDContentTree $Content $target
    @{PasswordRequired=$Config.Client.PasswordRequired} | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $source 'InstallConfig.json') -Encoding UTF8
    $template = Get-Content -LiteralPath (Join-Path $root 'Client\Test-Hardware.ps1') -Raw
    foreach ($purpose in @('Detection','Requirement')) {
        $text = $template.Replace('__OEM__',$Model.OEM).Replace('__IDS__',(@($Model.PlatformIds) -join ',')).Replace('__VERSION__',$Candidate.Version).Replace('__PURPOSE__',$purpose)
        $name = if ($purpose -eq 'Detection') { 'Detect-BIOS.ps1' } else { 'Require-Hardware.ps1' }
        $text | Set-Content -LiteralPath (Join-Path $Directory $name) -Encoding UTF8
    }
    $identity = "IntuneBiosManager/1/$($Model.OEM)/$(@($Model.PlatformIds) -join '-')/$($Candidate.Version)/$($Candidate.SHA256)"
    $metadata = [ordered]@{Identity=$identity;OEM=$Model.OEM;Model=$Model.Model;PlatformIds=@($Model.PlatformIds);Version=$Candidate.Version;DisplayName="BIOS - $($Model.OEM) $($Model.Model) - $($Candidate.Version)";Source=$Candidate.Url;SourceSHA256=$Candidate.SHA256;Built=(Get-Date).ToString('o')}
    $metadata | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $Directory 'Package.json') -Encoding UTF8
    return [pscustomobject]$metadata
}

function Expand-IBManualBIOS {
    param($Config,$Candidate,[string]$Path,[string]$WorkRoot,$LogSession)
    if ([IO.Path]::GetExtension($Path) -ine '.exe') { throw 'Manual source must be the original vendor BIOS SoftPaq/EXE.' }
    Assert-OSDVendorSignature $Path -OEM $Candidate.OEM
    $hash = Get-OSDFileSHA256 $Path
    if ($Candidate.SHA256 -and $hash -ine $Candidate.SHA256) { throw 'Manual source SHA-256 mismatch.' }
    $Candidate.SHA256 = $hash
    $content = Join-Path $WorkRoot 'Content'
    if ($Candidate.OEM -eq 'Dell') {
        New-Item -Path $content -ItemType Directory | Out-Null
        Copy-Item -LiteralPath $Path -Destination (Join-Path $content 'DellBIOS.exe')
    } else {
        $result = Invoke-OSDProcess -FilePath $Path -Arguments @('-e','-f',$content,'-s') -WorkingDirectory $WorkRoot -TimeoutSeconds $Config.Timeouts.ExtractionSeconds -LogSession $LogSession
        if ($result.ExitCode -notin @(0,1168)) { throw "HP extraction failed: $($result.ExitCode)" }
        $files = @(Get-OSDContentEntries $content | Where-Object { -not $_.IsDirectory -and $_.Length -gt 0 })
        $updaters = @($files | Where-Object { [IO.Path]::GetFileName($_.FullName) -in @('HpFirmwareUpdRec64.exe','HPBIOSUPDREC64.exe') })
        if (@($files | Where-Object { [IO.Path]::GetExtension($_.FullName) -ieq '.bin' }).Count -eq 0 -or $updaters.Count -eq 0) { throw 'HP extraction has no BIOS payload/updater.' }
        foreach ($updater in $updaters) { Assert-OSDVendorSignature $updater.FullName -OEM HP }
    }
    return $content
}
Export-ModuleMember -Function Read-IBConfiguration,New-IBClientBundle,Expand-IBManualBIOS
