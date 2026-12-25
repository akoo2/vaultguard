using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace VaultGuard;

public enum GateKind { Lease, Batch }
public enum GateState { Idle, Armed, Waiting, Closed }

/// <summary>
/// Holds one file with an exclusive handle plus an oplock. When another program opens the file, Windows
/// pauses that program and signals us. We then either refuse (keep the handle: the opener gets a sharing
/// violation) or release (close the handle: the open goes ahead).
/// </summary>
public sealed unsafe class FileGate : IDisposable
{
    const int BlockSize = 256;
    readonly Lock _lock = new();
    readonly ManualResetEvent _signal = new(false), _ackSignal = new(false);
    readonly Action<FileGate> _onOpener;
    // Native memory the kernel writes to while a request is pending: [overlapped][ack overlapped][in][out]
    byte* _block;
    SafeFileHandle? _handle;
    RegisteredWaitHandle? _wait;

    public string FilePath { get; }
    public Vault Vault { get; }
    public GateKind Kind { get; }
    public GateState State { get; private set; } = GateState.Idle;
    public DateTime WaitingSince { get; private set; }
    public DateTime NextTry { get; set; } = DateTime.MinValue;
    public int FailedTries { get; private set; }
    public int LastError { get; private set; }

    public FileGate(string path, Vault vault, GateKind kind, Action<FileGate> onOpener)
    {
        FilePath = path; Vault = vault; Kind = kind; _onOpener = onOpener;
        _block = (byte*)NativeMemory.AllocZeroed(BlockSize);
    }

    NativeOverlapped* Overlapped => (NativeOverlapped*)_block;
    NativeOverlapped* AckOverlapped => (NativeOverlapped*)(_block + 64);
    byte* Input => _block + 128;
    byte* Output => _block + 192;

    /// <summary>Fails harmlessly while another program has the file open; the engine tries again later.</summary>
    public bool TryArm()
    {
        lock (_lock)
        {
            if (State != GateState.Idle) return State != GateState.Closed;
            uint flags = Native.FILE_FLAG_OVERLAPPED | (Kind == GateKind.Lease ? Native.FILE_FLAG_OPEN_REQUIRING_OPLOCK : 0);
            var h = Native.CreateFileW(FilePath, Native.GENERIC_READ, 0, 0, 3, flags, 0);
            if (h.IsInvalid) { LastError = Marshal.GetLastPInvokeError(); h.Dispose(); FailedTries++; return false; }
            _handle = h;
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
        bool done;
        if (Kind == GateKind.Lease)
        {
            WriteLeaseInput(level: 1 | 2 | 4, flags: 1); // read + handle + write, "request"
            done = Native.DeviceIoControl(_handle!, Native.FSCTL_REQUEST_OPLOCK, Input, 12, Output, 24, null, Overlapped);
        }
        else done = Native.DeviceIoControl(_handle!, Native.FSCTL_REQUEST_BATCH_OPLOCK, null, 0, null, 0, null, Overlapped);

        LastError = done ? 0 : Marshal.GetLastPInvokeError();
        if (done || LastError != Native.ERROR_IO_PENDING) return false;
        State = GateState.Armed;
        _wait = ThreadPool.RegisterWaitForSingleObject(_signal, (_, _) => OnBreak(), null, Timeout.Infinite, executeOnlyOnce: true);
        return true;
    }

    void WriteLeaseInput(uint level, uint flags)
    {
        *(ushort*)Input = 1;          // version
        *(ushort*)(Input + 2) = 12;   // length
        *(uint*)(Input + 4) = level;
        *(uint*)(Input + 8) = flags;
    }

    void OnBreak()
    {
        lock (_lock)
        {
            if (State != GateState.Armed) return;
            State = GateState.Waiting;
            WaitingSince = DateTime.UtcNow;
        }
        _onOpener(this);
    }

    /// <summary>Turns away everyone who is waiting and stays on guard. Returns false if it had to let go of the file.</summary>
    public bool Refuse()
    {
        lock (_lock)
        {
            if (State != GateState.Waiting) return false;
            _ackSignal.Reset();
            *AckOverlapped = default;
            AckOverlapped->EventHandle = _ackSignal.SafeWaitHandle.DangerousGetHandle();
            bool ok;
            if (Kind == GateKind.Lease)
            {
                WriteLeaseInput(level: 0, flags: 2); // "acknowledge", keep nothing
                ok = Native.DeviceIoControl(_handle!, Native.FSCTL_REQUEST_OPLOCK, Input, 12, Output, 24, null, AckOverlapped);
            }
            else ok = Native.DeviceIoControl(_handle!, Native.FSCTL_OPLOCK_BREAK_ACK_NO_2, null, 0, null, 0, null, AckOverlapped);

            int error = ok ? 0 : Marshal.GetLastPInvokeError();
            if (!ok && error == Native.ERROR_IO_PENDING) ok = _ackSignal.WaitOne(500);
            LastError = error;

            State = GateState.Idle;
            // The handle stays exclusive the whole time, so a new opener in this gap is refused, not let in.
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
