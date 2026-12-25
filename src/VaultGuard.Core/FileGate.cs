using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace VaultGuard;

/// <summary>Volume and file number: what a file is, whatever name it was opened by.</summary>
public readonly record struct FileId(uint Volume, ulong Number)
{
    public bool Known => Number != 0;

    public static unsafe FileId Of(SafeFileHandle h)
    {
        uint* info = stackalloc uint[13]; // BY_HANDLE_FILE_INFORMATION
        return Native.GetFileInformationByHandle(h, info) ? new(info[7], ((ulong)info[11] << 32) | info[12]) : default;
    }

    /// <summary>Asks for attributes only, which never disturbs a guarded file.</summary>
    public static FileId Of(string path)
    {
        const uint ReadAttributes = 0x80, ShareAll = 7, OpenExisting = 3, AllowFolders = 0x02000000;
        using var h = Native.CreateFileW(path, ReadAttributes, ShareAll, 0, OpenExisting, AllowFolders, 0);
        return h.IsInvalid ? default : Of(h);
    }
}

public enum GateState { Idle, Armed, Waiting, Closed }

/// <summary>
/// Holds one file with an exclusive handle plus an oplock. When another program opens the file, Windows
/// pauses that program and signals us. We then either refuse (keep the handle: the opener gets a sharing
/// violation) or release (close the handle: the open goes ahead).
/// </summary>
public sealed unsafe class FileGate : IDisposable
{
    const int BlockSize = 128;
    readonly Lock _lock = new();
    readonly ManualResetEvent _signal = new(false), _ackSignal = new(false);
    readonly Action<FileGate> _onOpener;
    // Native memory the kernel writes to while a request is pending: [overlapped][ack overlapped]
    byte* _block;
    SafeFileHandle? _handle;
    RegisteredWaitHandle? _wait;

    public string FilePath { get; }
    public Vault Vault { get; }
    /// <summary>Stays the same when the file is reached through another name, such as a hard link.</summary>
    public FileId Id { get; private set; }
    public GateState State { get; private set; } = GateState.Idle;
    public DateTime WaitingSince { get; private set; }
    public DateTime NextTry { get; set; } = DateTime.MinValue;
    public int FailedTries { get; private set; }
    public int LastError { get; private set; }
    /// <summary>What the current decision is doing, to explain it if it gets stuck.</summary>
    public string Step { get; set; } = "";

    public FileGate(string path, Vault vault, Action<FileGate> onOpener)
    {
        FilePath = path; Vault = vault; _onOpener = onOpener;
        _block = (byte*)NativeMemory.AllocZeroed(BlockSize);
    }

    NativeOverlapped* Overlapped => (NativeOverlapped*)_block;
    NativeOverlapped* AckOverlapped => (NativeOverlapped*)(_block + 64);

    /// <summary>Fails harmlessly while another program has the file open; the engine tries again later.</summary>
    public bool TryArm()
    {
        lock (_lock)
        {
            if (State != GateState.Idle) return State != GateState.Closed;
            var h = Native.CreateFileW(FilePath, Native.GENERIC_READ, 0, 0, 3, Native.FILE_FLAG_OVERLAPPED, 0);
            if (h.IsInvalid) { LastError = Marshal.GetLastPInvokeError(); h.Dispose(); FailedTries++; return false; }
            _handle = h;
            Id = FileId.Of(h);
            if (Request()) { FailedTries = 0; return true; }
            CloseFile();
            FailedTries++;
            return false;
        }
    }

    bool Request()
    {
        _signal.Reset();
        *Overlapped = default;
        Overlapped->EventHandle = _signal.SafeWaitHandle.DangerousGetHandle();
        bool done = Native.DeviceIoControl(_handle!, Native.FSCTL_REQUEST_BATCH_OPLOCK, null, 0, null, 0, null, Overlapped);
        LastError = done ? 0 : Marshal.GetLastPInvokeError();
        if (done || LastError != Native.ERROR_IO_PENDING) return false;
        State = GateState.Armed;
        _wait = ThreadPool.RegisterWaitForSingleObject(_signal, (_, _) => OnBreak(), null, Timeout.Infinite, executeOnlyOnce: true);
        return true;
    }

    void OnBreak()
    {
        lock (_lock)
        {
            if (State != GateState.Armed) return;
            State = GateState.Waiting;
            WaitingSince = DateTime.UtcNow;
            Step = "waiting for a free thread";
        }
        _onOpener(this);
    }

    public void NoteBusy() => FailedTries++;

    /// <summary>Which programs have this file open right now. Asking disturbs nobody, unlike trying to open it.</summary>
    public unsafe List<int> Users()
    {
        const uint ReadAttributes = 0x80, ShareAll = 7, OpenExisting = 3;
        using var h = Native.CreateFileW(FilePath, ReadAttributes, ShareAll, 0, OpenExisting, 0, 0);
        if (h.IsInvalid) return [];
        long* status = stackalloc long[2];
        long* list = stackalloc long[65]; // count, then process numbers
        if (Native.NtQueryInformationFile(h, status, list, 65 * 8, 47) != 0) return [];
        var users = new List<int>();
        for (int i = 0; i < Math.Min(64, *(int*)list); i++) if (list[i + 1] != Environment.ProcessId) users.Add((int)list[i + 1]);
        return users;
    }

    /// <summary>Turns away everyone who is waiting and stays on guard. Returns false if it had to let go of the file.</summary>
    /// <param name="stillWaiting">Whether a refused program has yet to notice. Locking before it does would stop it again.</param>
    public bool Refuse(Func<bool> stillWaiting)
    {
        lock (_lock)
        {
            if (State != GateState.Waiting) return false;
            _ackSignal.Reset();
            *AckOverlapped = default;
            AckOverlapped->EventHandle = _ackSignal.SafeWaitHandle.DangerousGetHandle();
            bool ok = Native.DeviceIoControl(_handle!, Native.FSCTL_OPLOCK_BREAK_ACK_NO_2, null, 0, null, 0, null, AckOverlapped);
            int error = ok ? 0 : Marshal.GetLastPInvokeError();
            if (!ok && error == Native.ERROR_IO_PENDING) ok = _ackSignal.WaitOne(500);
            LastError = error;
            // The handle stays exclusive throughout, so anyone arriving now is refused, not let in.
            for (long end = Environment.TickCount64 + 50; ok && Environment.TickCount64 < end && stillWaiting();) Thread.Yield();

            State = GateState.Idle;
            if (ok && Request()) return true;
            CloseFile();
            NextTry = DateTime.MinValue;
            return ok;
        }
    }

    /// <summary>Lets everyone who is waiting through.</summary>
    public void Release(TimeSpan rearmAfter)
    {
        lock (_lock)
        {
            if (State is GateState.Closed) return;
            CloseFile();
            NextTry = DateTime.UtcNow + rearmAfter;
        }
    }

    void CloseFile()
    {
        bool pending = State == GateState.Armed;
        State = GateState.Idle;
        _wait?.Unregister(null);
        _wait = null;
        _handle?.Dispose();
        _handle = null;
        // Closing completes a pending request; wait so the kernel is finished with our memory.
        if (pending) _signal.WaitOne(1000);
    }

    public void Dispose()
    {
        lock (_lock)
        {
            if (State == GateState.Closed) return;
            CloseFile();
            State = GateState.Closed;
            NativeMemory.Free(_block);
            _block = null;
        }
        _signal.Dispose();
        _ackSignal.Dispose();
    }
}
