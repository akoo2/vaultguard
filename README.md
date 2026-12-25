# VaultGuard

[![Tests](https://github.com/akoo2/vaultguard/actions/workflows/test.yml/badge.svg)](https://github.com/akoo2/vaultguard/actions/workflows/test.yml)

**VaultGuard helps protect saved passwords, crypto wallets and chat logins on Windows from password stealers.** It holds any program that opens one of these files, checks who it is, and lets in only the app the file belongs to.

> **Early version.** It is tested only with stand-in apps and made-up files, not yet with real browsers, wallets or malware. Use it next to your antivirus, never instead of it.

![VaultGuard's Home page: strangers are blocked from two of three vaults](docs/images/home.png)

## Why

Password stealers don't need to break anything. Any program you run can normally read the files where your browser keeps its logins and cookies, copy them and leave within seconds. VaultGuard treats those files as **vaults**, each with one rightful owner.

## What it does

| Feature | What you get |
|---|---|
| **Vault guard** | Refuses other programs that open a vault, and shows you who tried |
| **File writes** | Shows which program is writing, or wrote, which file in your own folders and vaults |
| **Theft alert** | Warns when a program reaches for three or more vaults within a minute. If one it opens is set to Block, the program is frozen until you decide |
| **Decoy files** | Optional fake "seed phrase" and "passwords" files. A program that opens one gives itself away |
| **Clipboard guard** | Warns when a copied crypto address is swapped, or when the clipboard holds a typical scam command |
| **Browser alert** | Warns when a browser is started in the remote-control mode some stealers use |
| **Startup list** | Shows what starts with Windows, warns about new entries, and can switch them off and back on |
| **Scan and quarantine** | Asks your installed antivirus about a file and adds simple warning signs |
| **Checkup** | Reads your Windows security settings and says what could be better. It changes nothing |
| **I was hacked** | Seven steps to follow if something was stolen |

| File writes | Vaults |
|---|---|
| ![File writes: time, file, program and what it did](docs/images/file-writes.png) | ![Vaults: each app is off, watched only or blocked](docs/images/vaults.png) |
| **Alert** | **Dark mode** |
| ![Alert: a program acts like a password stealer and was frozen](docs/images/alert.png) | ![The Home page in dark mode](docs/images/home-dark.png) |

*The programs and files in these pictures are made up. They come from the automatic tests.*

## What it knows

- **Browsers:** Google Chrome, Microsoft Edge, Brave, Vivaldi, Opera, Opera GX, Firefox
- **Wallets:** Exodus, Electrum, Atomic Wallet, Guarda, Ledger, Bitcoin Core, Ethereum keystore
- **Password managers:** Bitwarden, 1Password
- **Messengers and games:** Discord, Telegram, Signal, Steam
- **Developer keys:** SSH keys, and logins for AWS, Azure, Kubernetes and Docker

You can also add your own files and folders.

## Install

1. Download the newest `VaultGuard-…-win-x64.zip` from [Releases](https://github.com/akoo2/vaultguard/releases). It is for 64-bit Windows and needs nothing else installed.
2. Unpack it into a folder of its own, such as `VaultGuard` in your user folder.
3. Start `VaultGuard.exe`.

**Windows may warn you** that the app is from an unknown publisher, because it has no paid signing certificate. Each release lists a SHA-256 checksum. If it matches your file, you have exactly what GitHub built:

```powershell
Get-FileHash .\VaultGuard-*-win-x64.zip
```

To update, choose **Exit and stop protecting** from the icon next to the clock, delete the old folder and unpack the new version in its place. Your settings are stored elsewhere and stay. [What's changed](CHANGELOG.md) lists what is new in each version.

### Build it yourself

You need [Git](https://git-scm.com) and the [.NET 10 SDK](https://dotnet.microsoft.com/download).

```powershell
git clone https://github.com/akoo2/vaultguard
cd vaultguard
dotnet publish src/VaultGuard.App -c Release -o "$env:USERPROFILE\VaultGuard"
& "$env:USERPROFILE\VaultGuard\VaultGuard.exe"
```

The optional service isn't part of this. It also needs the C++ build tools from Visual Studio:

```powershell
dotnet publish src/VaultGuard.Helper -c Release -r win-x64 -o "$env:USERPROFILE\VaultGuard"
```

## Use

1. **Start by watching.** At first VaultGuard blocks nothing. Use your apps as usual for a day or so, then look at **Vaults → Who opened them**.
2. **Turn on blocking** on the Home page, or choose **Block** for single apps under **Vaults**.
3. **Open each blocked app once** to check that it still works. If one doesn't, set it back to **Watch only**.
4. **Check your backups.** Backup software can be refused as well while an app is closed.

SSH keys and cloud logins stay on **Watch only** unless you block them yourself, because Git and other tools need to read them.

### Name quick programs too

Windows tells ordinary programs that a file changed, but not who changed it. A small optional service can: **Settings → File writes → Name quick programs too**. It is off until you switch it on. Windows then asks for permission once, and the service starts with Windows from then on.

- It runs with the limited `LocalService` account, not as an administrator.
- It sees the names of programs and files, never what is in them. It has no network code and takes no commands.
- It reports to your Windows account only, and leaves out the folders of other people on the same PC. Any program you run yourself could listen to those names too.
- After updating VaultGuard, the setting tells you if the service has a newer version.

Switch it off in the same place to remove it, or remove **VaultGuard file writes helper** in Windows' list of installed apps.

**To remove VaultGuard:** switch off **Name quick programs too**, put back anything you want from quarantine, turn on again any startup programs you switched off, and turn off decoy files and **Start VaultGuard with Windows**. Exit it, then delete its folder and `%LOCALAPPDATA%\VaultGuard`.

## What it can't do

- **Stop everything.** Malware with administrator rights, or hidden inside your real browser, gets past it. The guard also depends on timing. The gaps the tests found are [fixed](docs/how-it-works.md#rare-problems-the-tests-found), but there may be others.
- **Guard files that are in use.** While an app keeps a file open, another program can read that file. For Chrome-type browsers, `Local State`, which holds the key to the saved passwords, was still guarded in the tests while the stand-in browser was running.
- **Always name the writer.** A program that writes a small file and closes it at once shows as unknown, unless you switch on the [optional service](#name-quick-programs-too). Without it, the list names programs that had the file open just after it changed. That is usually the writer, but it can also be one that was only reading, or that wrote the same file within the last second or so.
- **Name programs with higher rights.** While the vault's own app is closed, programs it can't identify are refused.
- **Work next to another vault guard,** such as antitheft. Each sees the other as a stranger, so use one at a time.

## Privacy

VaultGuard has no network code and no account. Its settings, lists and quarantine stay in `%LOCALAPPDATA%\VaultGuard`. When you scan a file, it is handed to the antivirus on your computer, which follows its own settings.

## How it works

VaultGuard runs without administrator rights and without a driver. Only installing or removing the optional service needs permission. It uses a Windows feature that pauses a program at the moment it opens a file, which leaves time to check who is asking. [How the guard works](docs/how-it-works.md) explains it step by step.

## Tests

Every push runs the tests on GitHub's temporary Windows machines. The guard checks run on four machines at once, because timing problems don't show up every time.

The tests use made-up vaults and a **harmless pretend stealer** (`tests/PretendStealer`). It has no network code, opens only labelled fake files in its own test folder, and refuses to run on a normal PC.

You can also run them in Windows Sandbox. This is prepared but hasn't been tried yet:

1. Run `powershell -ExecutionPolicy Bypass -File sandbox\Build.ps1`. It compiles everything and starts none of it.
2. Open `sandbox\VaultGuardTest.wsb`.
3. Read `sandbox\results\results.txt`.

**Not tested yet:** real browsers, wallets and password managers, Windows 11, an account without administrator rights, clicking through the buttons and alerts, the tray icon, the optional service after a real restart of Windows, and finding real malware.

**Releases** are built by GitHub from the public code, not on anyone's PC. A release appears only after all tests pass and the finished download has been started once.

## Help out

Reports about real apps are the most useful, especially if a blocked app stops working. Open an [issue](https://github.com/akoo2/vaultguard/issues) with the app's name, its version and what happened. **Never attach vault files, passwords or seed phrases.**

## Credits

Inspired by the idea behind [antitheft](https://github.com/kinnector/antitheft). VaultGuard is an independent project and shares no code with it.

## License

Copyright (C) 2026 akoo2

VaultGuard is free software under the [GNU General Public License, version 3](LICENSE). You may use, change and share it. If you share a changed version, you must share its source code under the same license. It comes with no warranty.
