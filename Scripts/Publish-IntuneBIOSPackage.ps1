[CmdletBinding(SupportsShouldProcess)]
param([Parameter(Mandatory)][string]$PackageDirectory,[string]$ConfigPath,[switch]$AssignPilot)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
if (-not $ConfigPath) { $ConfigPath=Join-Path $root 'Config\BuildConfig.json' }
Import-Module (Join-Path $root 'Modules\IntuneBios.Build.psm1')
Import-Module (Join-Path $root 'Modules\IntuneBios.Graph.psm1')
$config=Read-IBConfiguration $ConfigPath
Publish-IBPackage $config $PackageDirectory -AssignPilot:$AssignPilot -WhatIf:$WhatIfPreference -Confirm:$false
