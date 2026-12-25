using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading.Channels;

namespace VaultGuard.Helper;

/// <summary>
/// Tells VaultGuard what was seen. Only the account that switched this on may listen, only on this computer, and nobody
/// can send anything: the pipe goes one way, so there are no commands to misuse.
/// </summary>
internal sealed class Pipe(string account)
{
    public const string Name = "VaultGuard.Writes";
    readonly List<Channel<string>> _listeners = [];

    public void Start()
    {
        for (int i = 0; i < 2; i++) new Thread(Serve) { IsBackground = true }.Start();
    }

    public void Tell(string line)
    {
        lock (_listeners) foreach (var l in _listeners) l.Writer.TryWrite(line);
    }

    void Serve()
    {
        while (true)
        {
            var waiting = Channel.CreateBounded<string>(new BoundedChannelOptions(50_000) { FullMode = BoundedChannelFullMode.DropWrite });
            try
            {
                var rules = new PipeSecurity();
                rules.SetAccessRuleProtection(true, false);
                rules.AddAccessRule(new(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
                rules.AddAccessRule(new(new SecurityIdentifier(account), PipeAccessRights.Read | PipeAccessRights.Synchronize, AccessControlType.Allow));
                rules.AddAccessRule(new(WindowsIdentity.GetCurrent().User!, PipeAccessRights.FullControl, AccessControlType.Allow));
                using var pipe = NamedPipeServerStreamAcl.Create(Name, PipeDirection.Out, 2, PipeTransmissionMode.Byte, PipeOptions.None, 0, 1 << 16, rules);
                pipe.WaitForConnection();
                lock (_listeners) _listeners.Add(waiting);
                while (true)
                {
                    // When there is nothing left to tell, say up to when that is true. It also shows whether VaultGuard has closed.
                    long reached = FileTrace.Reached;
                    string line = waiting.Reader.TryRead(out var next) ? next : $"T\t{reached}";
                    pipe.Write(Encoding.UTF8.GetBytes(line + "\n"));
                    if (next is null) Thread.Sleep(100);
                }
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or ObjectDisposedException) { Thread.Sleep(500); }
            finally { lock (_listeners) _listeners.Remove(waiting); }
        }
    }
}
