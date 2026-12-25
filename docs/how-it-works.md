# How the guard works

VaultGuard is an ordinary program without administrator rights. This page explains how it can still stop another program from reading a file.

## 1. Hold the file

For each vault file, VaultGuard opens the file so that nobody else can, and asks Windows for an *oplock* (opportunistic lock) on it. When another program opens the file, Windows pauses that program and tells VaultGuard.

VaultGuard then has two answers:

- **Refuse:** keep the file. The other program gets the error "file is in use".
- **Let in:** close the file. The other program continues as if nothing had happened.

Code: [`FileGate.cs`](../src/VaultGuard.Core/FileGate.cs)

## 2. Find out who is asking

The oplock says *that* someone is waiting, but not *who*. The waiting program is stuck in the middle of its request, so VaultGuard looks for programs paused in an "open file" call and reads which file they asked for.

Code: [`OpenerFinder.cs`](../src/VaultGuard.Core/OpenerFinder.cs)

## 3. Decide

A name such as `chrome.exe` proves nothing, because anyone can use it. A program counts as the vault's own app if its name fits and one of these is true:

- It carries a valid signature from the right publisher.
- It is in its proper install folder, and only administrators can change that folder.
- It is in its proper install folder and has a valid signature from another publisher. VaultGuard then adds a note.

For files and folders you add yourself, the program you picked is let in.

Programs you trust are let in too. In **Watch only** mode everyone is let in, and strangers are recorded.

Code: [`ProgramIdentity.cs`](../src/VaultGuard.Core/ProgramIdentity.cs), [`VaultCatalog.cs`](../src/VaultGuard.Core/VaultCatalog.cs)

## 4. The hard part: a stranger next to the real app

Letting the real app in means letting go of the file, and then everyone waiting would get in. So VaultGuard does this first:

1. Pause the strangers.
2. Cancel their requests while they are paused. They leave the queue without running any of their own code, so they can't ask again.
3. Look again, until no stranger is waiting.
4. Let the real app in, and lock the file again as soon as it is done. If the app is halfway through replacing the file, wait until it has finished.
5. Let the strangers continue. They get their refusal.

An earlier version let a stranger run for an instant so that it could receive its refusal. A program that kept retrying could use that instant to ask again, and sometimes got in. The tests now create this situation on purpose in every run.

### Rare problems the tests found

These showed up only now and then, and were fixed before the first release. Each now has its own check:

- **Letting go of the file.** Windows can refuse to lock a file again while another program is still opening it. VaultGuard then let go of the file, and strangers that kept trying got in. Now it holds on until the lock works, and reports a problem if it ever doesn't.
- **Refusing the real app.** If the computer stalled for a moment, an app that had just started could be refused together with a stranger. Now VaultGuard looks again if its list of running programs is older than 15 milliseconds.
- **Locking too early.** An app that saves by replacing its file could fail, because VaultGuard asked who had the file open, or locked it, before the app had finished. Now it waits for that first.
- **A thief slipping in with the real app.** Unknown programs are held for a moment while the real app opens its file, but only for a tenth of the time, so they aren't slowed down much. Once that was used up, a stealer that had just started could get in. Now programs are always held in their first five seconds.
- **Disturbing a refused program's other work.** If the computer stalled, cancelling its request could hit the next file it used. A cancel is now dropped before the program continues.

Code: [`GuardEngine.cs`](../src/VaultGuard.Core/GuardEngine.cs)

## 5. Spot a theft

A program that reaches for three or more vaults within 60 seconds, or that opens a decoy file, behaves like a stealer. VaultGuard raises an alert. If the vault it opens is set to **Block** and freezing is on, the program is also paused until you decide. Parts of Windows itself are not frozen, because that could lock up the desktop.

## File writes

This is a separate part. Windows reports that a file changed, but not who changed it. VaultGuard asks a moment later which programs have the file open. If the writer has already closed it, the list says "Unknown program" instead of guessing.

Asking means opening the file for an instant, and that can make a save fail if it happens while a program is replacing the file. So VaultGuard waits a quarter of a second first, and doesn't ask about files that were just renamed or replaced.

If a file changes again after a program was seen closing it, and nobody is seen this time, that change gets a row of its own without a name.

### The optional service

Windows keeps its own running record of file activity (ETW), and that record does say which program it was. Only some accounts may read it, so a small service does: `VaultGuard.Helper`. It runs as `LocalService` with one harmless privilege, and lies in Program Files, where ordinary programs can't change it.

It sends one line per write through a named pipe: what happened, when, which program, which file. The pipe goes one way, so there are no commands that another program could misuse. VaultGuard checks that the pipe belongs to `LocalService` before it believes anything, because any program could make a pipe with the same name.

While the service is connected, VaultGuard no longer has to open a changed file to see who wrote it. If the service has nothing to say about a change, VaultGuard looks as before.

Code: [`WriteWatch.cs`](../src/VaultGuard.Core/WriteWatch.cs), [`WriterHelper.cs`](../src/VaultGuard.Core/WriterHelper.cs), [`VaultGuard.Helper`](../src/VaultGuard.Helper)

## Where things are

| Folder | What is in it |
|---|---|
| `src/VaultGuard.Core` | The guard, the vault list, file writes, scan, checkup and settings |
| `src/VaultGuard.App` | The window, alerts and tray icon (WPF) |
| `src/VaultGuard.Helper` | The optional service that names every writer |
| `tests/SandboxTests` | All checks. They run only on a throwaway machine |
| `tests/PretendStealer` | The harmless stand-in for a password stealer |
| `sandbox` | The prepared Windows Sandbox test |

VaultGuard is written in C# for .NET 10 and uses no outside packages.
