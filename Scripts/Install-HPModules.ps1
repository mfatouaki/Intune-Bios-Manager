# Installs the HP Client Management Script Library (HPCMSL) into Modules\HP.
# HP does not allow redistributing it, so it is not stored in this repository.
# Needs internet access to the PowerShell Gallery.
param([string]$Version = '1.9.0')
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$target = Join-Path $root 'Modules\HP'
New-Item -ItemType Directory -Path $target -Force | Out-Null
Save-Module -Name HPCMSL -RequiredVersion $Version -Path $target -Repository PSGallery -Force
Write-Output ("HPCMSL $Version saved to $target")
