# AUTOMACAO-FIELD

[![PowerShell](https://img.shields.io/badge/PowerShell-5.1%2B-5391FE?logo=powershell&logoColor=white)](#requirements) [![Windows](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D6)](#requirements) [![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**English** | [Português (Brasil)](README.pt-BR.md)

> **Post-format setup for Windows workstations, without babysitting the machine.**

automacao-field is a set of scripts (PowerShell + Batch) I use in field support to get a Windows machine ready after a clean install. It renames the machine after its asset tag, sets up the local administrator, installs the selected software and **carries on by itself after the reboot**, with nobody sitting in front of the screen.

It used to be all manual: rename, fix the admin account, install some fifteen programs one by one, wait for Office. Now the technician runs a `.bat`, answers two questions, ticks what the machine needs and moves on to the next ticket.

> **Core rule:** every install has a plan B. If winget fails or there is no internet, the script falls back to the offline installer on the USB drive.

> The prompts, logs and folder names are in Portuguese, since the tool is used by a Brazilian support team.

## Execution flow

```text
Phase 1 (before reboot)
  1. Rename       Asks for the asset tag (6 letters + 6 digits) and schedules the new name.
  2. Local admin  Asks for the password, renames the built-in account to admin.local and turns on AutoLogon.
  3. Selection    Three Out-GridView windows: basic software, Office and security/drivers.
  4. State        Saves the choices to C:\Setup_Temp\setup_state.json, registers RunOnce and reboots.

Phase 2 (after reboot)
  5. Resume       Automatic logon, RunOnce calls the script again and it reads the state.
  6. Install      Basic software -> Office -> security, marking each item as processed.
  7. Cleanup      Turns off AutoLogon, deletes the password from the registry, the RunOnce entry and the state file.
```

```mermaid
flowchart LR
    A[Instalacao.bat<br/>requests elevation] --> B[Phase 1<br/>name, admin, selection]
    B --> C[Save state<br/>+ RunOnce]
    C --> D((Reboot))
    D --> E[Phase 2<br/>read state]
    E --> F{Next item}
    F -->|already processed| F
    F --> G[winget]
    G -->|failed / offline| H[offline installer]
    G --> I[mark as processed]
    H --> I
    I --> F
    I -->|unexpected reboot| D
    F -->|done| J[Cleanup<br/>AutoLogon, password, state]
```

## How each program is installed

| Type | Behavior |
|---|---|
| `WINGET` | Tries `winget install`. With no internet, no winget or an error, falls back to the installer in `ID_Backup`. |
| `LOCAL` | Runs the installer from the `Programas DTI` folder (`.msi`, `.exe` or `.bat`). MSI packages always get `/norestart`. |
| `LOCAL_INTERATIVO` | Opens the installer and waits for the technician to finish and close it. |
| `WIN_FEATURE` | Enables .NET 3.5 through DISM; if that fails, uses the offline installer. |
| `OFFICE` | Mounts the selected `.img` and runs `Setup64.exe`. |

Special cases:

| Program | What the script does |
|---|---|
| **Lightshot** | The installer hangs at the end, so it is killed after 15 seconds. |
| **Office** | Closes the "You're all set" window that the setup leaves open. |
| **.NET 3.5** | Bypasses WSUS only while DISM runs (a domain machine cannot download it otherwise). The offline installer has no silent mode, so the script confirms its screens with ENTER. |
| **Endpoint Encryption** | Installs .NET 3.5 first, opens the `.txt` with the steps and waits for the manual install. |
| **TeamViewer** | Imports `TeamViewer_Settings.reg` if it sits next to the installer. |
| **Check Point VPN** | Registers the site set in `$ServidorVPN` through `trac.exe`. |

Programs that are already installed (checked by the path in `Verifica`) are skipped.

## Requirements

- Windows 10 or 11.
- PowerShell 5.1 (ships with Windows).
- An account with administrator rights (the `.bat` asks for elevation by itself).
- Optional: internet and winget. Without them, everything comes from the `Programas DTI` folder.

## Usage

1. Copy `Instalacao.bat` and `Setup_Master_DTI.ps1` into a `Scripts` folder on a USB drive (or a network share), with `Programas DTI` next to it (see the [folder layout](#folder-layout)).
2. Adjust the [settings](#configuration) at the top of `Setup_Master_DTI.ps1`.
3. Run `Instalacao.bat` on the freshly installed machine.
4. Answer the questions, tick the programs and let the machine reboot.

**Keep the USB drive plugged in after the reboot:** phase 2 runs from it.

## Configuration

The variables are at the top of `Setup_Master_DTI.ps1`:

| Variable | Default | Description |
|---|---|---|
| `$UsuarioAdmin` | `admin.local` | Name given to the built-in administrator account (SID `-500`). |
| `$ServidorVPN` | `vpn.suaempresa.com` | Site registered in the Check Point VPN client. **Replace it with your company's.** |
| `$MaxRetomadas` | `5` | How many times phase 2 may restart after a reboot before giving up. |
| `$TempDir` | `C:\Setup_Temp` | Where the state file lives between reboots. |
| `$LogDir` | `C:\Logs_Setup` | Log folder. |

The administrator password is **not stored in the script**: it is asked for at run time, with confirmation.

Programs are listed in three catalogs in the same file: `$CatalogoBasico`, `$CatalogoOffice` and `$CatalogoSeguranca`. To add one, add a line:

```powershell
[PSCustomObject]@{ Nome = "7-Zip"; Tipo = "WINGET"; ID = "7zip.7zip"; Verifica = "C:\Program Files\7-Zip\7zFM.exe"; ID_Backup = "$ProgramsDir\01 - 7zip\7z2409-x64.exe"; Args_Backup = "/S" }
```

| Field | Purpose |
|---|---|
| `Nome` | Name shown in the selection window and in the logs. |
| `Tipo` | `WINGET`, `LOCAL` or `LOCAL_INTERATIVO`. |
| `ID` | winget package ID or path to the local installer. |
| `Args` | Arguments for the local installer (silent mode). |
| `Verifica` | Path that shows the program is already installed. Empty = always install. |
| `ID_Backup` / `Args_Backup` | Offline installer and its arguments, used when winget does not work. |

## Folder layout

The script looks for installers in `..\Programas DTI`, relative to its own folder:

```text
.
├── Scripts/
│   ├── Instalacao.bat          Entry point: requests elevation and calls the .ps1
│   └── Setup_Master_DTI.ps1    All the logic for both phases
└── Programas DTI/              Offline installers
    ├── 00 - Zoom/
    ├── 01 - 7zip/
    ├── 02 - Navegadores/
    ├── ...
    └── Microsoft Office/
        ├── HomeBusiness2021Retail.img
        └── ...
```

Folder and file names must match the paths in the catalogs.

## Logs

| File | Contents |
|---|---|
| `C:\Logs_Setup\Setup_Geral.log` | Everything that happened, with timestamps. |
| `C:\Logs_Setup\Erros_Individuais\<program>.txt` | One file per program that failed, to find the problem quickly. |

## Security

- **AutoLogon password:** until phase 2 finishes, the password is stored in plain text in `Winlogon\DefaultPassword`, which is how Windows AutoLogon works. It is deleted at the end, even when something fails.
- **AutoLogon limit:** AutoLogon is set to last only 3 logons. If the script dies halfway, Windows itself turns it off and deletes the password.
- **winget hash check:** hash verification stays on. A package that fails it falls back to the offline installer instead of being installed unchecked.
- **WSUS:** the policy is turned off only while DISM installs .NET 3.5 and is restored right after.

## Design decisions

- **Two phases with a reboot in between.** A new computer name only applies after a restart, and some installers depend on it. Splitting the work keeps every prompt at the start; after that the machine runs on its own.
- **State in JSON, progress per item.** Each program is marked as processed as soon as it finishes. If an installer reboots the machine, phase 2 picks up where it stopped instead of installing everything again.
- **RunOnce is registered again in phase 2.** Windows deletes the entry as soon as it runs; without this, an unexpected reboot would leave the machine idle with AutoLogon still on.
- **Online first, offline always available.** winget brings the latest version, but customer networks are unpredictable. The USB drive makes sure the install finishes.
- **Internet check over HTTP, not ping.** ICMP is often blocked on corporate networks. The check retries because Wi-Fi may not be connected right after the reboot.
- **Selection with Out-GridView.** It ships with Windows, supports multi-select and needs no dependencies.

## Known limitations

- Phase 2 runs from the USB drive or network share. If the drive letter changes or the share is not mounted at logon, it does not resume.
- Registering the VPN site (`trac create`) may ask to accept the server fingerprint in the console.
- The offline .NET 3.5 installer is driven by pressing ENTER every 30 seconds, which depends on the order of its screens.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.
