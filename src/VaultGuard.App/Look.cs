using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Animation;
using Microsoft.Win32;

namespace VaultGuard.App;

/// <summary>The app's colours, for light, dark and high contrast.</summary>
public static class Look
{
    static readonly (string Key, uint Light, uint Dark)[] Colours =
    [
        ("Ground", 0xF4F5F8, 0x0A0C16), ("Card", 0xFFFFFF, 0x131627), ("Ink", 0x0D1020, 0xF2F4FC), ("OnInk", 0xFFFFFF, 0x0A0C16),
        ("Mute", 0x565D73, 0xA0A8C3), ("Hairline", 0xDFE2EA, 0x282D45), ("Blue", 0x1F2BE0, 0x2F3BF0), ("OnBlue", 0xFFFFFF, 0xFFFFFF),
        ("Link", 0x1F2BE0, 0xAAB3FF), ("Tint", 0xE7E9FF, 0x20265A), ("Warm", 0xFFE3D1, 0x3D2214), ("WarmText", 0xA33A00, 0xFFB185)
    ];

    public static void FollowWindows()
    {
        Apply(WindowsIsDark());
        SystemEvents.UserPreferenceChanged += (_, _) => App.Current.Dispatcher.BeginInvoke(() => Apply(WindowsIsDark()));
    }

    static bool WindowsIsDark() =>
        Registry.GetValue(@"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "AppsUseLightTheme", 1) is 0;

    public static void Apply(bool dark)
    {
        foreach (var (key, light, night) in Colours)
        {
            uint c = dark ? night : light;
            var colour = SystemParameters.HighContrast ? HighContrast(key) : Color.FromRgb((byte)(c >> 16), (byte)(c >> 8), (byte)c);
            var brush = new SolidColorBrush(colour);
            brush.Freeze();
            App.Current.Resources[key] = brush;
        }
    }

    static Color HighContrast(string key) => key switch
    {
        "Ground" or "Card" or "Tint" or "Warm" => SystemColors.WindowColor,
        "Blue" or "Ink" => SystemColors.HighlightColor is var h && key == "Blue" ? h : SystemColors.WindowTextColor,
        "OnBlue" => SystemColors.HighlightTextColor,
        "OnInk" => SystemColors.WindowColor,
        "Link" => SystemColors.HotTrackColor,
        _ => SystemColors.WindowTextColor
    };
}

/// <summary>The vault dial: one section for each protected app. Solid means blocked, an outline means only watched.</summary>
public sealed class Dial : FrameworkElement
{
    public static readonly DependencyProperty StrokeProperty = DependencyProperty.Register(nameof(Stroke), typeof(Brush), typeof(Dial),
        new FrameworkPropertyMetadata(Brushes.White, FrameworkPropertyMetadataOptions.AffectsRender));
    public static readonly DependencyProperty SectionsProperty = DependencyProperty.Register(nameof(Sections), typeof(string), typeof(Dial),
        new FrameworkPropertyMetadata("", FrameworkPropertyMetadataOptions.AffectsRender));
    static readonly DependencyProperty TurnProperty = DependencyProperty.Register("Turn", typeof(double), typeof(Dial),
        new FrameworkPropertyMetadata(0.0, FrameworkPropertyMetadataOptions.AffectsRender));

    public Brush Stroke { get => (Brush)GetValue(StrokeProperty); set => SetValue(StrokeProperty, value); }
    /// <summary>One letter for each app: B for blocked, anything else for watched.</summary>
    public string Sections { get => (string)GetValue(SectionsProperty); set => SetValue(SectionsProperty, value); }

    /// <summary>One turn of the wheel, unless animations are switched off in Windows.</summary>
    public void Spin()
    {
        if (SystemParameters.ClientAreaAnimation)
            BeginAnimation(TurnProperty, new DoubleAnimation(-150, 0, TimeSpan.FromSeconds(1.2)) { EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut } });
    }

    protected override void OnRender(DrawingContext draw)
    {
        double unit = Math.Min(ActualWidth, ActualHeight) / 360;
        if (unit <= 0) return;
        bool small = unit < 0.25; // the logo: no thin lines, they would blur
        Point At(double degrees, double radius)
        {
            double a = (degrees - 90) * Math.PI / 180;
            return new(ActualWidth / 2 + Math.Cos(a) * radius * unit, ActualHeight / 2 + Math.Sin(a) * radius * unit);
        }
        void Arc(double from, double to, double radius, double width)
        {
            var shape = new StreamGeometry();
            using (var g = shape.Open())
            {
                g.BeginFigure(At(from, radius), false, false);
                g.ArcTo(At(to, radius), new(radius * unit, radius * unit), 0, to - from > 180, SweepDirection.Clockwise, true, false);
            }
            draw.DrawGeometry(null, new Pen(Stroke, width * unit), shape);
        }

        int n = Math.Max(1, Sections.Length);
        double part = 360.0 / n, gap = Math.Min(small ? 16 : 9, part * 0.25);
        for (int i = 0; i < n; i++)
        {
            double from = i * part + gap / 2, to = (i + 1) * part - gap / 2;
            if (i < Sections.Length && Sections[i] == 'B') Arc(from, to, 140, small ? 56 : 40);
            else { Arc(from, to, 158, 3); Arc(from, to, 122, 3); }
        }
        if (small) { draw.DrawEllipse(Stroke, null, At(0, 0), 44 * unit, 44 * unit); return; }

        draw.PushOpacity(0.55);
        for (int i = 0; i < 60; i++) draw.DrawLine(new Pen(Stroke, 2 * unit), At(i * 6, 96), At(i * 6, 104));
        draw.Pop();
        double turn = (double)GetValue(TurnProperty);
        var spoke = new Pen(Stroke, 12 * unit) { StartLineCap = PenLineCap.Round, EndLineCap = PenLineCap.Round };
        for (int i = 0; i < 3; i++) draw.DrawLine(spoke, At(0, 0), At(turn + i * 120, 68));
        draw.DrawEllipse(Stroke, null, At(0, 0), 30 * unit, 30 * unit);
    }
}
