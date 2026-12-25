# VaultGuard

Keeps your browser logins, wallets, password managers and chat apps for the one app that owns them. An independent project inspired by the idea behind [antitheft](https://github.com/kinnector/antitheft); it shares no code with it.

**Status: early version.** Tested only as described under "Tests". Keep your antivirus on.

## What it does

- **Vault guard.** Holds any program that opens a vault file, checks who it is, then lets in the real app and refuses others. Starts in watch-only mode; you choose which vaults to block.
- **Theft pattern alert.** Freezes a program that reaches for several vaults within a minute, in vaults set to Block.
- **Decoy files, clipboard guard, browser remote-control alert, startup list with undo, scan and quarantine, health check, and a "what to do if I was hacked" list.**

Nothing is sent anywhere. Settings, the activity list and quarantine are in `%LOCALAPPDATA%\VaultGuard`.

## What it can't do

- Stop malware that has administrator rights, or that hides inside your real browser.
- Guard a file while its own app keeps it open. For Chrome-type browsers it still guards `Local State`, which holds the key to saved passwords.
- Name a program that has higher rights than VaultGuard. While the vault's app is closed, unknown programs are refused. **That can include backup software, so check that your backups still work.**
- Run next to another vault guard, such as antitheft, without conflicts. Each will see the other as a stranger. Use one at a time.

## Tests

Tests run only in Windows Sandbox, with made-up vaults and a harmless pretend stealer. The Sandbox has no network.

1. `powershell -ExecutionPolicy Bypass -File sandbox\Build.ps1` compiles everything and runs nothing.
2. Open `sandbox\VaultGuardTest.wsb`. It tests, then closes itself.
3. Read `sandbox\results\results.txt`.

Needs the .NET 10 SDK to compile and the .NET 10 Desktop Runtime to run.
