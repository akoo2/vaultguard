# Compiles VaultGuard and prepares the Sandbox test. Runs nothing that was compiled.
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot; $root = Split-Path $here
$app = Join-Path $here 'app'; $results = Join-Path $here 'results'
if (Test-Path $app) { Remove-Item $app -Recurse -Force }
New-Item -ItemType Directory -Force $app, $results | Out-Null
function Publish-Part($project, $to) {
    dotnet publish (Join-Path $root $project) -c Release -o (Join-Path $app $to) -v q --nologo
    if ($LASTEXITCODE -ne 0) { throw "Compiling $project failed" }
}
Publish-Part 'src\VaultGuard.App' 'app'
Publish-Part 'tests\SandboxTests' 'tests'
Publish-Part 'tests\PretendStealer' 'tests\stealer'
Copy-Item (Join-Path $here 'run.cmd') $app
$esc = { param($s) [Security.SecurityElement]::Escape($s) }
@"
<Configuration>
  <Networking>Disable</Networking>
  <VGpu>Disable</VGpu>
  <AudioInput>Disable</AudioInput>
  <VideoInput>Disable</VideoInput>
  <PrinterRedirection>Disable</PrinterRedirection>
  <ClipboardRedirection>Disable</ClipboardRedirection>
  <MemoryInMB>4096</MemoryInMB>
  <MappedFolders>
    <MappedFolder><HostFolder>$(& $esc $app)</HostFolder><SandboxFolder>C:\App</SandboxFolder><ReadOnly>true</ReadOnly></MappedFolder>
    <MappedFolder><HostFolder>$(& $esc (Join-Path $env:ProgramFiles 'dotnet'))</HostFolder><SandboxFolder>C:\dotnet</SandboxFolder><ReadOnly>true</ReadOnly></MappedFolder>
    <MappedFolder><HostFolder>$(& $esc $results)</HostFolder><SandboxFolder>C:\Results</SandboxFolder><ReadOnly>false</ReadOnly></MappedFolder>
  </MappedFolders>
  <LogonCommand><Command>cmd.exe /c C:\App\run.cmd</Command></LogonCommand>
</Configuration>
"@ | Out-File (Join-Path $here 'VaultGuardTest.wsb') -Encoding utf8
"Ready: $(Join-Path $here 'VaultGuardTest.wsb')"
