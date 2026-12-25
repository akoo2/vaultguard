@echo off
rem Runs inside Windows Sandbox only.
if /i not "%USERNAME%"=="WDAGUtilityAccount" (echo This only runs inside Windows Sandbox. & exit /b 2)
set DOTNET_ROOT=C:\dotnet
echo started %time% > C:\Results\progress.txt
xcopy /e /i /q /y C:\App C:\SandboxTest\bin >nul
C:\SandboxTest\bin\tests\SandboxTests.exe > C:\Results\console.txt 2>&1
echo exit code %errorlevel% >> C:\Results\console.txt
C:\SandboxTest\bin\app\VaultGuard.exe --home C:\SandboxTest\FakeProfile --screenshots C:\Results\screens
echo finished %time% > C:\Results\DONE.txt
shutdown /s /t 5
