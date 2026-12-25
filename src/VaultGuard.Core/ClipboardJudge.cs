using System.Text.RegularExpressions;

namespace VaultGuard;

public sealed record ClipboardWarning(string Title, string Message, string? Original);

/// <summary>Judges clipboard changes in memory. Nothing is written to disk.</summary>
public sealed partial class ClipboardJudge
{
    [GeneratedRegex(@"^(bc1[a-z0-9]{25,87}|[13][1-9A-HJ-NP-Za-km-z]{25,34})$")] private static partial Regex Bitcoin();
    [GeneratedRegex("^0x[0-9a-fA-F]{40}$")] private static partial Regex Ethereum();
    [GeneratedRegex("^T[1-9A-HJ-NP-Za-km-z]{33}$")] private static partial Regex Tron();
    [GeneratedRegex("^(ltc1[a-z0-9]{25,87}|[LM][1-9A-HJ-NP-Za-km-z]{26,33})$")] private static partial Regex Litecoin();
    [GeneratedRegex("^[48][1-9A-HJ-NP-Za-km-z]{94}$")] private static partial Regex Monero();
    [GeneratedRegex("^[1-9A-HJ-NP-Za-km-z]{43,44}$")] private static partial Regex Solana();

    // Signs of the "paste this to prove you're human" scam.
    [GeneratedRegex(@"\b(powershell|pwsh|mshta|cmd(\.exe)?\s+/c|rundll32|regsvr32|wscript|cscript|bitsadmin|certutil|msiexec|curl|conhost)\b", RegexOptions.IgnoreCase)]
    private static partial Regex Tool();
    [GeneratedRegex(@"https?:|\b(iwr|irm|invoke-webrequest|downloadstring|downloadfile)\b", RegexOptions.IgnoreCase)]
    private static partial Regex Fetch();
    [GeneratedRegex(@"\b(iex|invoke-expression|frombase64string)\b|\s-e\w*\s+[A-Za-z0-9+/=]{20,}|\s-w\w*\s+h\w*|\|\s*(cmd|sh|bash)\b", RegexOptions.IgnoreCase)]
    private static partial Regex Hide();
    [GeneratedRegex(@"not a robot|captcha|verif(y|ication)|human|cloudflare|ray id", RegexOptions.IgnoreCase)]
    private static partial Regex Lure();

    string? _coin, _address;
    DateTime _when;

    public static string? CoinOf(string text)
    {
        string t = text.Trim();
        return Bitcoin().IsMatch(t) ? "Bitcoin" : Ethereum().IsMatch(t) ? "Ethereum" : Tron().IsMatch(t) ? "Tron"
            : Litecoin().IsMatch(t) ? "Litecoin" : Monero().IsMatch(t) ? "Monero" : Solana().IsMatch(t) ? "Solana" : null;
    }

    /// <summary>Call before VaultGuard itself puts an address on the clipboard.</summary>
    public void Expect(string text) => (_coin, _address, _when) = (CoinOf(text), text.Trim(), DateTime.UtcNow);

    /// <param name="idle">Time since the last key press or mouse action.</param>
    public ClipboardWarning? Changed(string text, DateTime now, TimeSpan idle)
    {
        text = text.Trim();
        if (text.Length is 0 or > 20_000) { _address = null; return null; }

        string? coin = CoinOf(text);
        var (oldCoin, old, gap) = (_coin, _address, now - _when);
        (_coin, _address, _when) = (coin, coin is null ? null : text, now);
        if (coin != null && coin == oldCoin && old != null && old != text)
        {
            // People rarely copy two different addresses this fast, and never without touching the computer.
            bool swapped = gap < TimeSpan.FromSeconds(3) || (gap < TimeSpan.FromSeconds(60) && idle > TimeSpan.FromSeconds(1));
            if (swapped)
                return new($"Your copied {coin} address was changed",
                    $"You copied {Short(old)}, but the clipboard now holds {Short(text)}. Malware does this to redirect payments. Check the whole address before you send anything.", old);
        }
        return coin is null ? CommandWarning(text) : null;
    }

    public static ClipboardWarning? CommandWarning(string text)
    {
        if (!Tool().IsMatch(text)) return null;
        int signs = (Fetch().IsMatch(text) ? 1 : 0) + (Hide().IsMatch(text) ? 1 : 0) + (Lure().IsMatch(text) ? 1 : 0);
        if (signs < 2) return null; // a plain download command is everyday developer work
        return new("Don't paste this command",
            "The clipboard holds a command that downloads or hides something. If a website told you to paste it to prove you're human, it's a scam. No real check works that way.", null);
    }

    static string Short(string a) => a.Length <= 16 ? a : a[..8] + "…" + a[^6..];
}
