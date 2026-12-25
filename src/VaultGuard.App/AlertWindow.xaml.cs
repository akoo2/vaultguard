using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace VaultGuard.App;

public sealed record AlertButton(string Text, Action Act);
public sealed record Alert(string Key, bool Critical, string Heading, string Body, string Details, AlertButton[] Buttons);

/// <summary>Shows alerts one at a time in the corner of the screen, without taking the keyboard.</summary>
public partial class AlertWindow : Window
{
    static readonly Queue<Alert> Waiting = new();
    static readonly Dictionary<string, DateTime> Shown = [];
    static AlertWindow? _open;
    public static AlertWindow? Open => _open;

    AlertWindow(Alert a)
    {
        InitializeComponent();
        Heading.Text = a.Heading;
        Body.Text = a.Body;
        Details.Text = a.Details;
        Details.Visibility = a.Details.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
        Bar.Background = new SolidColorBrush(a.Critical ? Color.FromRgb(220, 38, 38) : Color.FromRgb(217, 119, 6));
        foreach (var b in a.Buttons.Append(new AlertButton("Close", () => { })))
        {
            var button = new Button { Content = b.Text, Margin = new Thickness(0, 0, 8, 8) };
            button.Click += (_, _) =>
            {
                try { b.Act(); Close(); }
                catch (Exception e) when (e is System.IO.IOException or UnauthorizedAccessException or InvalidOperationException) { Details.Text = e.Message; Details.Visibility = Visibility.Visible; }
            };
            Buttons.Children.Add(button);
        }
        SizeChanged += (_, _) => { Left = SystemParameters.WorkArea.Right - ActualWidth - 16; Top = SystemParameters.WorkArea.Bottom - ActualHeight - 16; };
        Closed += (_, _) => { _open = null; Next(); };
    }

    public static void Raise(Alert a)
    {
        if (Shown.TryGetValue(a.Key, out var last) && DateTime.UtcNow - last < TimeSpan.FromMinutes(1)) return;
        Shown[a.Key] = DateTime.UtcNow;
        if (Waiting.Count < 20) Waiting.Enqueue(a);
        Next();
    }

    static void Next()
    {
        if (_open != null || !Waiting.TryDequeue(out var a)) return;
        _open = new AlertWindow(a);
        _open.Show();
    }
}
