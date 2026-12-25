using System.Runtime.InteropServices;

namespace VaultGuard.Helper;

internal static unsafe partial class Native
{
    // Services
    [StructLayout(LayoutKind.Sequential)] public struct ServiceEntry { public char* Name; public delegate* unmanaged<int, char**, void> Main; }
    [StructLayout(LayoutKind.Sequential)] public struct ServiceStatus { public int Type, State, Accepts, ExitCode, SpecificCode, CheckPoint, WaitHint; }
    [LibraryImport("advapi32", SetLastError = true)] public static partial int StartServiceCtrlDispatcherW(ServiceEntry* table);
    [LibraryImport("advapi32", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)] public static partial nint RegisterServiceCtrlHandlerExW(string name, delegate* unmanaged<int, int, void*, void*, int> handler, void* context);
    [LibraryImport("advapi32", SetLastError = true)] public static partial int SetServiceStatus(nint service, ServiceStatus* status);
    [LibraryImport("advapi32", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)] public static partial nint OpenSCManagerW(string? machine, string? database, uint access);
    [LibraryImport("advapi32", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    public static partial nint CreateServiceW(nint manager, string name, string display, uint access, uint type, uint start, uint error, string command, string? group, nint tag, string? dependencies, string account, string? password);
    [LibraryImport("advapi32", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)] public static partial nint OpenServiceW(nint manager, string name, uint access);
    [LibraryImport("advapi32", SetLastError = true)] public static partial int StartServiceW(nint service, int count, char** arguments);
    [LibraryImport("advapi32", SetLastError = true)] public static partial int ControlService(nint service, int control, ServiceStatus* status);
    [LibraryImport("advapi32", SetLastError = true)] public static partial int QueryServiceStatus(nint service, ServiceStatus* status);
    [LibraryImport("advapi32", SetLastError = true)] public static partial int DeleteService(nint service);
    [LibraryImport("advapi32", SetLastError = true)] public static partial int CloseServiceHandle(nint handle);
    [LibraryImport("advapi32", SetLastError = true)] public static partial int ChangeServiceConfig2W(nint service, int level, void* info);
    [LibraryImport("kernel32", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)] public static partial int MoveFileExW(string from, string? to, uint flags);

    // Windows' own record of file activity
    [LibraryImport("advapi32", StringMarshalling = StringMarshalling.Utf16)] public static partial int StartTraceW(out ulong session, string name, void* properties);
    [LibraryImport("advapi32", StringMarshalling = StringMarshalling.Utf16)] public static partial int ControlTraceW(ulong session, string? name, void* properties, uint control);
    [LibraryImport("advapi32")] public static partial int EnableTraceEx2(ulong session, Guid* provider, uint control, byte level, ulong any, ulong all, uint timeout, void* parameters);
    [LibraryImport("advapi32", SetLastError = true)] public static partial ulong OpenTraceW(void* logfile);
    [LibraryImport("advapi32")] public static partial int ProcessTrace(ulong* traces, int count, void* start, void* end);
    [LibraryImport("advapi32")] public static partial int CloseTrace(ulong trace);
    [LibraryImport("tdh")] public static partial int TdhGetEventInformation(void* record, int contexts, void* context, void* info, ref int size);

    [LibraryImport("ntdll")] public static partial int NtQuerySystemInformation(int cls, void* buffer, int length, int* needed);
    [LibraryImport("kernel32", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)] public static partial int QueryDosDeviceW(string device, char* target, int length);
}
