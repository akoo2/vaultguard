// The part of VaultGuard that needs permission once: it sees which program writes which file and tells VaultGuard.
//
//  * Runs as a Windows service with the limited LocalService account, not as an administrator.
//  * Lies in Program Files, where only an administrator can change it.
//  * Reads names of programs and files, never what is in them. It has no network code and takes no commands.
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32;
using VaultGuard.Helper;

[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)] // never load parts from the folder it is started in

unsafe
{
    const string Service = "VaultGuardWrites";
    string folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "VaultGuard Helper"), target = Path.Combine(folder, "VaultGuard.Helper.exe");
    const string Listed = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\VaultGuardHelper";

    try
    {
        switch (args)
        {
            case ["run", var sid]:
                ServiceProgram.Account = new SecurityIdentifier(sid).Value;
                return ServiceProgram.Run(Service);
            case ["install", var sid]:
                return Install(new SecurityIdentifier(sid).Value);
            case ["uninstall"] when !Environment.IsPrivilegedProcess: // from Windows' list of apps: ask for permission
                using (var again = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(Environment.ProcessPath!, "uninstall") { UseShellExecute = true, Verb = "runas" })!)
                {
                    again.WaitForExit();
                    return again.ExitCode;
                }
            case ["uninstall"]:
                return Uninstall();
            default:
                return 2;
        }
    }
    catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or System.ComponentModel.Win32Exception)
    {
        return e is System.ComponentModel.Win32Exception w && w.NativeErrorCode != 0 ? w.NativeErrorCode : 1;
    }

    int Install(string account)
    {
        Remove();
        Directory.CreateDirectory(folder);
        for (int i = 0; ; i++)
            try { File.Copy(Environment.ProcessPath!, target, true); break; }
            catch (Exception e) when (i < 50 && e is (IOException or UnauthorizedAccessException)) { Thread.Sleep(100); } // the old one is still closing
        nint manager = Check(Native.OpenSCManagerW(null, null, 2)); // may create services
        // Starts with Windows. Quotes matter: without them a program named C:\Program.exe would be started instead.
        nint service = Check(Native.CreateServiceW(manager, Service, "VaultGuard file writes", 0xF01FF, 0x10, 2, 1, $"\"{target}\" run {account}", null, 0, null, @"NT AUTHORITY\LocalService", null));
        fixed (char* about = "Tells VaultGuard which program writes which file. It sees names only, never contents. Switch it off in VaultGuard's settings.")
        fixed (char* privileges = "SeChangeNotifyPrivilege\0") // the only privilege it keeps
        {
            char* text = about;
            Native.ChangeServiceConfig2W(service, 1, &text);
            text = privileges;
            if (Native.ChangeServiceConfig2W(service, 6, &text) == 0) throw new System.ComponentModel.Win32Exception();
            int* restart = stackalloc int[6] { 1, 5000, 1, 60000, 0, 0 }; // start again after a crash, twice
            byte* failure = stackalloc byte[40];
            new Span<byte>(failure, 40).Clear();
            *(int*)failure = 86400;
            *(int*)(failure + 24) = 3;
            *(int**)(failure + 32) = restart;
            Native.ChangeServiceConfig2W(service, 2, failure);
            int always = 1; // also when it stops by itself with an error
            Native.ChangeServiceConfig2W(service, 4, &always);
        }
        using (var key = Registry.LocalMachine.CreateSubKey(Listed)) // so it can also be removed in Windows' settings
        {
            key.SetValue("DisplayName", "VaultGuard file writes helper");
            key.SetValue("Publisher", "VaultGuard");
            key.SetValue("UninstallString", $"\"{target}\" uninstall");
            key.SetValue("NoModify", 1);
            key.SetValue("NoRepair", 1);
        }
        if (Native.StartServiceW(service, 0, null) == 0) throw new System.ComponentModel.Win32Exception();
        int state = WaitFor(service, 4); // running
        Native.CloseServiceHandle(service);
        Native.CloseServiceHandle(manager);
        return state == 4 ? 0 : 3;
    }

    int Uninstall()
    {
        Remove();
        Registry.LocalMachine.DeleteSubKeyTree(Listed, false);
        if (!Directory.Exists(folder)) return 0;
        for (int i = 0; File.Exists(target); i++)
            try { File.Delete(target); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                if (i < 20 && !string.Equals(Environment.ProcessPath, target, StringComparison.OrdinalIgnoreCase)) { Thread.Sleep(100); continue; }
                Native.MoveFileExW(target, null, 4); // it can't delete itself while it runs, so Windows does it at the next start
                Native.MoveFileExW(folder, null, 4);
                return 0;
            }
        Directory.Delete(folder);
        return 0;
    }

    void Remove()
    {
        nint manager = Check(Native.OpenSCManagerW(null, null, 1)), service = Native.OpenServiceW(manager, Service, 0xF01FF);
        if (service != 0)
        {
            Native.ServiceStatus status;
            Native.ControlService(service, 1, &status);
            WaitFor(service, 1); // stopped
            if (Native.DeleteService(service) == 0 && Marshal.GetLastPInvokeError() != 1072) throw new System.ComponentModel.Win32Exception(); // 1072: already on its way out
            Native.CloseServiceHandle(service);
        }
        Native.CloseServiceHandle(manager);
    }

    static int WaitFor(nint service, int state)
    {
        Native.ServiceStatus status = default;
        for (int i = 0; i < 100; i++)
        {
            Native.QueryServiceStatus(service, &status);
            if (status.State == state || (state == 4 && status.State == 1 && i > 5)) break;
            Thread.Sleep(100);
        }
        return status.State;
    }

    static nint Check(nint handle) => handle != 0 ? handle : throw new System.ComponentModel.Win32Exception();
}

internal static unsafe class ServiceProgram
{
    public static string Account = "";
    static string _name = "";
    static nint _status;
    static volatile bool _stopping;

    public static int Run(string name)
    {
        _name = name;
        fixed (char* n = name)
        {
            var table = stackalloc Native.ServiceEntry[2];
            table[0] = new() { Name = n, Main = &Serve };
            table[1] = default;
            return Native.StartServiceCtrlDispatcherW(table) != 0 ? 0 : Marshal.GetLastPInvokeError();
        }
    }

    [UnmanagedCallersOnly]
    static void Serve(int count, char** arguments)
    {
        _status = Native.RegisterServiceCtrlHandlerExW(_name, &OnControl, null);
        Report(2, 0);
        int error;
        try
        {
            var pipe = new Pipe(Account);
            FileTrace.Told = (kind, time, pid, program, path) => pipe.Tell($"{kind}\t{time}\t{pid}\t{program}\t{path}");
            using (var profiles = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"))
            using (var own = profiles?.OpenSubKey(Account))
                (FileTrace.Profiles, FileTrace.OwnProfile) = (profiles?.GetValue("ProfilesDirectory") as string ?? "", own?.GetValue("ProfileImagePath") as string ?? "");
            FileTrace.Started = () => { pipe.Start(); Report(4, 0); }; // not before it really hears everything
            error = FileTrace.Run();
            if (error == 0 && !_stopping) error = 1; // somebody else ended it, so start again
        }
        catch (Exception) { error = 1; }
        Report(1, error);
    }

    [UnmanagedCallersOnly]
    static int OnControl(int control, int type, void* data, void* context)
    {
        if (control is 1 or 5) { _stopping = true; Report(3, 0); FileTrace.Stop(); } // stop, or Windows shuts down
        return 0;
    }

    static void Report(int state, int error)
    {
        var s = new Native.ServiceStatus { Type = 0x10, State = state, Accepts = state == 4 ? 5 : 0, ExitCode = error, WaitHint = state is 2 or 3 ? 10000 : 0 };
        Native.SetServiceStatus(_status, &s);
    }
}
