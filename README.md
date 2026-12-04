# Intune BIOS Manager (Preview)

> **Status: under active development.** This project is not yet stable. Behavior and configuration may change between commits. Validate it in a test environment before any production use.

PowerShell tool that builds BIOS update packages for HP and Dell, publishes them to Microsoft Intune as Win32 apps, and installs them on devices with safety checks.

| Vendor | Status |
|---|---|
| HP | Implemented |
| Dell | Implemented, disabled by default, not tested yet |

Always test on one device first. Run the build with `-WhatIf` before you publish.

## How it works

1. **Build** (`Scripts/Start-IntuneBIOSBuild.ps1`): finds the latest BIOS for each enabled model in `Config/BuildConfig.json` (HP and Dell catalogs), or takes a package you provide (`-Mode Manual`). It builds an `.intunewin` package. It does not flash the build computer.
2. **Publish** (`Scripts/Publish-IntuneBIOSPackage.ps1`): creates the Win32 app in Intune with Microsoft Graph, using certificate authentication. With `-AssignPilot`, it assigns the app to the pilot group only.
3. **Install on the device** (`Client/Install-BIOS.ps1`, runs as SYSTEM): checks that the package matches the device, applies the BIOS, and lets Intune handle the restart. A startup task then checks the real BIOS version and resumes only the BitLocker suspension that the package created.

## Safety

- The package must match the device manufacturer and platform ID, or nothing runs.
- No automatic restart. Intune owns the restart.
- BitLocker is suspended only for the update, and resumed only if this package suspended it.
- Download hosts are restricted to HP and Dell addresses (`AllowedHosts`).
- No secret is stored in the package. The BIOS password is set on the device with `Scripts/Set-BIOSCredential.ps1`: an encrypted file for HP, a machine-scoped DPAPI file for Dell.

## Requirements

- Windows PowerShell 5.1, 64-bit
- HP Client Management Script Library (HPCMSL) 1.9.0 in `Modules/HP`. HP's license does not allow redistribution, so it is not in this repo. Install it with one command: `.\Scripts\Install-HPModules.ps1` (downloads it from the PowerShell Gallery).
- [Microsoft Win32 Content Prep Tool](https://github.com/microsoft/Microsoft-Win32-Content-Prep-Tool) (`IntuneWinAppUtil.exe`), included in `Tools` unchanged. See [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)
- An Entra app registration with a certificate, allowed to create Win32 apps through Graph

## Configure

Edit `Config/BuildConfig.json`. The values in this repo are examples: tenant ID, pilot group ID, models and platform IDs. Replace the zero GUIDs with your own.

## Run

```powershell
.\Scripts\Start-IntuneBIOSBuild.ps1 -WhatIf
.\Scripts\Start-IntuneBIOSBuild.ps1 -DiscoveryOnly
.\Scripts\Start-IntuneBIOSBuild.ps1 -Publish -AssignPilot
```

Offline checks: `Tests/Test-Offline.ps1`.

## License

The code written for this project is under the [MIT License](LICENSE). Third-party components keep their own licenses; see [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
