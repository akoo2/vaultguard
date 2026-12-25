using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace VaultGuard;

internal static unsafe class Native
{
    public const uint GENERIC_READ = 0x80000000;
    public const uint FILE_FLAG_OVERLAPPED = 0x40000000;
    public const int ERROR_IO_PENDING = 997;

    public const uint FSCTL_REQUEST_BATCH_OPLOCK = 0x00090008;
    public const uint FSCTL_OPLOCK_BREAK_ACK_NO_2 = 0x00090050;

    public const uint PROCESS_VM_READ = 0x0010, PROCESS_QUERY_INFORMATION = 0x0400,
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000, PROCESS_SUSPEND_RESUME = 0x0800, PROCESS_TERMINATE = 0x0001, PROCESS_DUP_HANDLE = 0x0040;
    public const uint THREAD_GET_CONTEXT = 0x0008, THREAD_QUERY_INFORMATION = 0x0040;

    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint disposition, uint flags, IntPtr template);

    [DllImport("kernel32", SetLastError = true)]
    public static extern bool DeviceIoControl(SafeFileHandle h, uint code, void* input, int inputLength, void* output, int outputLength, int* returned, NativeOverlapped* overlapped);

    [DllImport("kernel32", SetLastError = true)]
    public static extern bool GetFileInformationByHandle(SafeFileHandle h, uint* info);

    [DllImport("kernel32", SetLastError = true)]
    public static extern IntPtr OpenThread(uint access, bool inherit, int id);

    [DllImport("kernel32", SetLastError = true)]
    public static extern IntPtr OpenProcess(uint access, bool inherit, int id);

    [DllImport("kernel32", SetLastError = true)]
    public static extern bool CloseHandle(IntPtr h);

    [DllImport("kernel32", SetLastError = true)]
    public static extern bool ReadProcessMemory(IntPtr process, IntPtr address, void* buffer, nint length, out nint read);

    [DllImport("kernel32", SetLastError = true)]
    public static extern bool GetThreadContext(IntPtr thread, void* context);

    [DllImport("kernel32", SetLastError = true)]
    public static extern bool TerminateProcess(IntPtr process, uint code);

    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool QueryFullProcessImageNameW(IntPtr process, uint flags, char* buffer, ref int size);

    [DllImport("kernel32", SetLastError = true)]
    public static extern bool GetProcessTimes(IntPtr process, out long create, out long exit, out long kernel, out long user);

    [DllImport("ntdll")]
    public static extern int NtQuerySystemInformation(int cls, void* buffer, int length, out int needed);

    [DllImport("ntdll")]
    public static extern int NtQueryInformationThread(IntPtr thread, int cls, void* buffer, int length, int* needed);

    [DllImport("ntdll")]
    public static extern int NtQueryInformationProcess(IntPtr process, int cls, void* buffer, int length, out int needed);

    [DllImport("ntdll")]
    public static extern int NtQueryInformationFile(SafeFileHandle file, void* status, void* buffer, int length, int cls);

    [DllImport("kernel32", SetLastError = true)]
    public static extern bool DuplicateHandle(IntPtr fromProcess, IntPtr handle, IntPtr toProcess, out IntPtr copy, uint access, bool inherit, uint options);

    [DllImport("ntdll")]
    public static extern int NtSuspendProcess(IntPtr process);

    [DllImport("ntdll")]
    public static extern int NtResumeProcess(IntPtr process);

    // Signatures
    [StructLayout(LayoutKind.Sequential)]
    public struct WINTRUST_FILE_INFO { public int Size; public char* Path; public IntPtr File; public Guid* KnownSubject; }

    [StructLayout(LayoutKind.Sequential)]
    public struct WINTRUST_DATA
    {
        public int Size; public IntPtr PolicyCallback, SipClient; public uint UiChoice, RevocationChecks, UnionChoice;
        public WINTRUST_FILE_INFO* File; public uint StateAction; public IntPtr StateData; public char* Url;
        public uint ProviderFlags, UiContext; public IntPtr SignatureSettings;
    }

    [DllImport("wintrust")]
    public static extern int WinVerifyTrust(IntPtr window, Guid* action, WINTRUST_DATA* data);

    [DllImport("wintrust", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool CryptCATAdminAcquireContext2(out IntPtr admin, IntPtr subsystem, string algorithm, IntPtr policy, uint flags);

    [DllImport("wintrust", SetLastError = true)]
    public static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr admin, SafeFileHandle file, ref int size, byte* hash, uint flags);

    [DllImport("wintrust", SetLastError = true)]
    public static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr admin, byte* hash, int size, uint flags, IntPtr previous);

    [DllImport("wintrust")]
    public static extern bool CryptCATAdminReleaseCatalogContext(IntPtr admin, IntPtr catalog, uint flags);

    [DllImport("wintrust")]
    public static extern bool CryptCATAdminReleaseContext(IntPtr admin, uint flags);

    // Installed antivirus
    [DllImport("amsi", CharSet = CharSet.Unicode)]
    public static extern int AmsiInitialize(string app, out IntPtr context);
    [DllImport("amsi")]
    public static extern void AmsiUninitialize(IntPtr context);
    [DllImport("amsi", CharSet = CharSet.Unicode)]
    public static extern int AmsiScanBuffer(IntPtr context, byte* buffer, uint length, string name, IntPtr session, out int result);
    [DllImport("wscapi")]
    public static extern int WscGetSecurityProviderHealth(uint providers, out int health);
}
