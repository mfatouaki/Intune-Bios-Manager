<# Run locally on a TEST DEVICE as administrator, not on the build server.
   Dell: securely prompt and provision a machine-scoped DPAPI password.
   HP: provision an encrypted HPQPswd BIN supplied by the administrator.
   No secret is included in an Intune Win32 package. #>
[CmdletBinding(SupportsShouldProcess)]
param([Parameter(Mandatory)][ValidateSet('HP','Dell')][string]$OEM, [string]$HPPasswordBin)
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run as administrator on the target test device.' }
$root = Join-Path $env:ProgramData 'IntuneBiosManager\Secrets'
if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Provision $OEM BIOS credential locally")) { return }
New-Item -Path $root -ItemType Directory -Force | Out-Null
$acl = New-Object Security.AccessControl.DirectorySecurity
$acl.SetAccessRuleProtection($true, $false)
foreach ($sid in @('S-1-5-18','S-1-5-32-544')) {
    $rule = New-Object Security.AccessControl.FileSystemAccessRule ([Security.Principal.SecurityIdentifier]$sid), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'
    $acl.AddAccessRule($rule)
}
Set-Acl -LiteralPath $root -AclObject $acl
if ($OEM -eq 'HP') {
    if (-not $HPPasswordBin -or -not (Test-Path -LiteralPath $HPPasswordBin -PathType Leaf)) { throw 'Supply the encrypted HPQPswd password BIN via -HPPasswordBin.' }
    Copy-Item -LiteralPath $HPPasswordBin -Destination (Join-Path $root 'HPPassword.bin') -Force
} else {
    Add-Type -AssemblyName System.Security
    $password = Read-Host 'Actual Dell BIOS setup password' -AsSecureString
    $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($password)
    try {
        $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer)
        if ([string]::IsNullOrEmpty($plain)) { throw 'The BIOS password cannot be empty.' }
        $bytes = [Text.Encoding]::UTF8.GetBytes($plain)
        $encrypted = [Security.Cryptography.ProtectedData]::Protect($bytes, $null, [Security.Cryptography.DataProtectionScope]::LocalMachine)
        [IO.File]::WriteAllBytes((Join-Path $root 'DellPassword.dpapi'), $encrypted)
    } finally {
        if ($bytes) { [Array]::Clear($bytes, 0, $bytes.Length) }
        $plain = $null
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer)
        $password.Dispose()
    }
}
Write-Output 'Credential provisioned locally. No credential was uploaded.'
