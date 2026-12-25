# What's changed

## 0.2.0

**New**

- **Name quick programs too.** An optional Windows service names programs that write a file and close it at once. It is off until you switch it on under **Settings → File writes**. Windows asks for permission once, and the service then starts with Windows. [What it sees and how to remove it](README.md#name-quick-programs-too)
- A row's details on the File writes page say how the program was found.

**Fixed**

- A quick change to a file could be listed under another program that had written the same file a few seconds before or after.
- An app that had just replaced its own vault file was sometimes listed as "Unknown program".

## 0.1.0

- First version.
