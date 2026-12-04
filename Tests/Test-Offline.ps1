<# Offline tests: synthetic payload only. No vendor download, Graph auth,
   BIOS execution, BitLocker changes or scheduled-task registration. #>
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $root 'Modules\IntuneBios.Build.psm1') -Force
Import-Module (Join-Path $root 'Modules\Common\IntuneBios.Common.psm1')
Import-Module (Join-Path $root 'Modules\IntuneBios.Graph.psm1') -Force
$script:count=0
function Assert-Test { param([bool]$Condition,[string]$Name); if (-not $Condition) {throw "FAIL: $Name"}; $script:count++; Write-Host "PASS: $Name" }
$work=Join-Path $PSScriptRoot ('Run-'+[guid]::NewGuid().ToString('N').Substring(0,8))
New-Item -Path $work -ItemType Directory | Out-Null
try {
    $errorsFound=@()
    Get-ChildItem $root -Recurse -File -Include *.ps1,*.psm1 | Where-Object FullName -NotMatch '\\Modules\\HP\\' | ForEach-Object {
        $tokens=$null; $parseErrors=$null
        [Management.Automation.Language.Parser]::ParseFile($_.FullName,[ref]$tokens,[ref]$parseErrors) | Out-Null
        $errorsFound+=@($parseErrors)
    }
    Assert-Test ($errorsFound.Count -eq 0) 'All project PowerShell files parse'
    $config=Read-IBConfiguration (Join-Path $root 'Config\BuildConfig.json')
    Assert-Test ($config.PackageType -eq 'BIOS' -and [IO.Path]::IsPathRooted($config.Providers.HP.ModuleRoot)) 'BIOS-only configuration and SDK path'
    $ownScripts=@(Get-ChildItem $root -Recurse -File -Include *.ps1,*.psm1 | Where-Object FullName -NotMatch '\\Modules\\HP\\|\\Tests\\')
    $forbidden=@($ownScripts | Select-String -Pattern 'Get-OSDConfiguration|Invoke-OSDAdminServiceGet|New-OSDAdminPackageResource|Invoke-OSDDriverInstall|SMS_Package|ConfigMgr|CMSite|TSEnvironment')
    Assert-Test ($forbidden.Count -eq 0) 'No SCCM or driver-install code in Intune project scripts'
    $invalid=$config | ConvertTo-Json -Depth 10 | ConvertFrom-Json
    $invalid.Models[0].PlatformIds=@('../bad')
    $invalidPath=Join-Path $work 'Invalid.json'
    $invalid | ConvertTo-Json -Depth 10 | Set-Content $invalidPath
    $rejected=$false; try {Read-IBConfiguration $invalidPath | Out-Null} catch {$rejected=$true}
    Assert-Test $rejected 'Unsafe platform rejected'
    $rejected=$false; try {Assert-OSDHttpsUri 'https://driverautomationtool.com/bios.exe' $config.Providers.HP.AllowedHosts | Out-Null} catch {$rejected=$true}
    Assert-Test $rejected 'Non-vendor BIOS endpoint rejected'
    $ps=Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
    & $ps -NoProfile -File (Join-Path $root 'Scripts\Start-IntuneBIOSBuild.ps1') -WhatIf | Out-Null
    Assert-Test ($LASTEXITCODE -eq 0) 'Build entry point defaults work in PowerShell 5.1'
    & $ps -NoProfile -File (Join-Path $root 'Scripts\Start-IntuneBIOSBuild.ps1') -Mode Manual -Model HP-640-G11 -WhatIf | Out-Null
    Assert-Test ($LASTEXITCODE -eq 1) 'Manual entry point requires an exact version and source'
    $model=$config.Models[1]
    $candidate=[pscustomobject]@{OEM='Dell';Type='BIOS';Version='1.52.0';SoftPaqId='TEST1';Url='Local synthetic test';ReleaseDate='2026-12-04';ExpectedSize=0L;SHA256=('A'*64);FirmwareFamily=''}
    $content=Join-Path $work 'Payload'; New-Item -Path $content -ItemType Directory | Out-Null
    'SYNTHETIC PAYLOAD - NEVER EXECUTE' | Set-Content (Join-Path $content 'DellBIOS.exe')
    $identity=[pscustomobject]@{Type='BIOS';OEM='Dell';Model=$model.Model;PlatformIds=$model.PlatformIds;OS=[pscustomobject]@{Architecture='x64'}}
    New-OSDContentManifest $identity $candidate $content | Out-Null
    Import-Module (Join-Path $root 'Client\IntuneBios.Client.psm1')
    $hardware=[pscustomobject]@{OEM='Dell';PlatformIds=@('0A36')}
    Read-OSDClientManifest $content -Type BIOS -Hardware $hardware | Out-Null
    Assert-Test $true 'Generated manifest accepted by client'
    'CORRUPTION' | Add-Content (Join-Path $content 'DellBIOS.exe')
    $rejected=$false; try {Read-OSDClientManifest $content -Type BIOS -Hardware $hardware | Out-Null} catch {$rejected=$true}
    Assert-Test $rejected 'Client rejects modified firmware content'
    'SYNTHETIC PAYLOAD - NEVER EXECUTE' | Set-Content (Join-Path $content 'DellBIOS.exe')
    $directory=Join-Path $work 'Package'; New-Item -Path $directory -ItemType Directory | Out-Null
    $metadata=New-IBClientBundle $model $candidate $content $directory $config
    Assert-Test (Test-Path (Join-Path $directory 'Source\Content\DellBIOS.exe')) 'Client bundle contains original Dell payload'
    $detect=Get-Content (Join-Path $directory 'Detect-BIOS.ps1') -Raw
    Assert-Test ($detect -notmatch '__OEM__|__IDS__|__VERSION__|__PURPOSE__' -and $detect -match '0A36,0A37') 'Detection tokens and multiple platforms rendered'
    $app=New-IBAppBody $metadata $directory
    Assert-Test ($app.installExperience.runAsAccount -eq 'system' -and $app.rules.Count -eq 2 -and $app.applicableArchitectures -eq 'x64') 'Win32 app SYSTEM, x64, detection and requirement'
    Assert-Test (@($app.returnCodes | Where-Object {$_.returnCode -eq 3010 -and $_.type -eq 'softReboot'}).Count -eq 1) 'Restart delegated to Intune via 3010'
    Assert-Test (([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($app.rules[0].scriptContent))) -eq $detect) 'Detection script round-trip through Graph payload'
    # Execute only the generated read-only hardware rule, with synthetic CIM responses.
    $wrapper=Join-Path $work 'RuleMock.ps1'
    @'
param([string]$Rule,[string]$Manufacturer,[string]$Sku,[string]$Version)
function Get-CimInstance {
    param([string]$ClassName,[int]$OperationTimeoutSec)
    if ($ClassName -eq 'Win32_ComputerSystem') {return [pscustomobject]@{Manufacturer=$Manufacturer;SystemSKUNumber=$Sku}}
    if ($ClassName -eq 'Win32_BIOS') {return [pscustomobject]@{SMBIOSBIOSVersion=$Version}}
    throw 'Unexpected hardware query'
}
& $Rule
exit $LASTEXITCODE
'@ | Set-Content $wrapper
    $ps=Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $output=& $ps -NoProfile -File $wrapper -Rule (Join-Path $directory 'Require-Hardware.ps1') -Manufacturer 'Dell Inc.' -Sku '0A37' -Version '1.0.0'
    Assert-Test ($LASTEXITCODE -eq 0 -and $output -eq 'True') 'Requirement accepts second configured platform'
    $output=& $ps -NoProfile -File $wrapper -Rule (Join-Path $directory 'Require-Hardware.ps1') -Manufacturer 'Dell Inc.' -Sku 'FFFF' -Version '1.0.0'
    Assert-Test ($LASTEXITCODE -eq 0 -and $output -eq 'False') 'Requirement excludes wrong platform'
    & $ps -NoProfile -File $wrapper -Rule (Join-Path $directory 'Detect-BIOS.ps1') -Manufacturer 'Dell Inc.' -Sku '0A36' -Version '1.51.0' | Out-Null
    Assert-Test ($LASTEXITCODE -eq 1) 'Detection rejects older BIOS'
    & $ps -NoProfile -File $wrapper -Rule (Join-Path $directory 'Detect-BIOS.ps1') -Manufacturer 'Dell Inc.' -Sku '0A36' -Version '1.53.0' | Out-Null
    Assert-Test ($LASTEXITCODE -eq 0) 'Detection accepts newer BIOS without downgrade'
    # Microsoft packaging tool handles only the above synthetic files.
    $utility=Join-Path $root 'Tools\IntuneWinAppUtil.exe'
    $sig=Get-AuthenticodeSignature $utility
    Assert-Test ($sig.Status -eq 'Valid' -and $sig.SignerCertificate.Subject -match 'O=Microsoft Corporation') 'Microsoft packaging utility signature'
    $win32=Join-Path $directory 'Win32'; New-Item -Path $win32 -ItemType Directory | Out-Null
    $log=New-OSDLogSession $work
    $packed=Invoke-OSDProcess -FilePath $utility -Arguments @('-c',(Join-Path $directory 'Source'),'-s','Install-BIOS.ps1','-o',$win32,'-q') -WorkingDirectory $work -TimeoutSeconds 120 -LogSession $log
    $intunewin=Join-Path $win32 'Install-BIOS.intunewin'
    if (-not (Test-Path $intunewin)) { Write-Host $packed.StandardOutput; Write-Host $packed.StandardError; Get-ChildItem $win32 | Format-Table Name }
    Assert-Test ($packed.ExitCode -eq 0 -and (Test-Path $intunewin)) 'Real .intunewin creation with synthetic payload'
    $upload=Join-Path $work 'Upload'; New-Item -Path $upload -ItemType Directory | Out-Null
    $info=Get-IBEncryptionInfo $intunewin $upload
    Assert-Test ($info.Size -gt 0 -and $info.SizeEncrypted -gt 0 -and $info.Encryption.fileDigestAlgorithm -eq 'SHA256') 'Read actual Intune encryption metadata'
    $result=Publish-IBPackage $config $directory -WhatIf
    Assert-Test ($null -eq $result) 'Publication WhatIf performs no authentication/upload'
    # Mock only the extraction process: accept HP 1168 with payload, reject empty output.
    $build=Get-Module IntuneBios.Build
    $extractTest=& $build {
        param($Config,$Work)
        function Assert-OSDVendorSignature {}
        function Invoke-OSDProcess {
            param($FilePath,$Arguments,$WorkingDirectory,$TimeoutSeconds,$LogSession)
            $destination=$Arguments[2]
            New-Item $destination -ItemType Directory | Out-Null
            if ($script:producePayload) {
                'fake' | Set-Content (Join-Path $destination 'ROM.bin')
                'fake' | Set-Content (Join-Path $destination 'HpFirmwareUpdRec64.exe')
            }
            [pscustomobject]@{ExitCode=1168}
        }
        $source=Join-Path $Work 'Manual.exe'; 'fake' | Set-Content $source
        $candidate=[pscustomobject]@{OEM='HP';SHA256=''}
        $script:producePayload=$true
        $a=Join-Path $Work 'ExtractA'; New-Item $a -ItemType Directory | Out-Null
        $accepted=Expand-IBManualBIOS $Config $candidate $source $a $null
        $script:producePayload=$false
        $b=Join-Path $Work 'ExtractB'; New-Item $b -ItemType Directory | Out-Null
        $rejected=$false; try {Expand-IBManualBIOS $Config $candidate $source $b $null | Out-Null} catch {$rejected=$true}
        return [bool]($accepted -and $rejected)
    } $config $work
    Assert-Test $extractTest 'HP 1168 accepted with payload; empty extraction rejected'
    $hp=Import-Module (Join-Path $root 'Client\IntuneBios.HPBIOS.psm1') -PassThru
    $dell=Import-Module (Join-Path $root 'Client\IntuneBios.DellBIOS.psm1') -PassThru
    Get-OSDHPBIOSPolicy | Out-Null; Get-OSDDellBIOSPolicy | Out-Null
    Assert-Test $true 'Both vendor policies load'
    # Confirm functions must reject an older BIOS BEFORE reaching a resume call.
    foreach ($module in @($hp,$dell)) {
        $blocked=& $module {
            function Assert-OSDHPFullWindows {}
            function Assert-OSDDellFullWindows {}
            function Get-OSDClientHardware { [pscustomobject]@{OEM=if ($ExecutionContext.SessionState.Module.Name -match 'Dell') {'Dell'} else {'HP'};PlatformIds=@('8C86');BIOSVersion='1.0.0'} }
            function Resume-OSDBitLockerProtection {throw 'RESUME REACHED'}
            function Get-OSDDellBitLockerState {throw 'RESUME REACHED'}
            try {
                if ($ExecutionContext.SessionState.Module.Name -match 'Dell') {Confirm-OSDDellBIOSApplied '2.0.0' @('8C86') -ResumeBitLocker | Out-Null}
                else {Confirm-OSDHPBIOSApplied '2.0.0' @('8C86') -ResumeBitLocker | Out-Null}
                return $false
            } catch {return $_.Exception.Message -notmatch 'RESUME REACHED'}
        }
        Assert-Test $blocked "$($module.Name): older BIOS prevents resumption"
    }
    Write-Host "Offline validation: $script:count checks passed. No live deployment tested."
} finally {
    $parent=[IO.Path]::GetFullPath($PSScriptRoot).TrimEnd('\')+'\'
    if ([IO.Path]::GetFullPath($work).StartsWith($parent,[StringComparison]::OrdinalIgnoreCase)) {Remove-Item -LiteralPath $work -Recurse -Force}
}
