using System;
using System.Collections.Generic;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using Avalonia.Threading;

namespace GameLauncher.Views;

/// <summary>A non-activating topmost notification, independent of the desktop shell.</summary>
internal sealed class NotificationBanner : Window
{
    private static readonly Queue<(string Title, string Body)> Pending = new();
    private static NotificationBanner? _current;
    private static bool _stopped;
    private static readonly DispatcherTimer Timer = new() { Interval = TimeSpan.FromSeconds(5) };

    static NotificationBanner()
    {
        Timer.Tick += (_, _) =>
        {
            Timer.Stop();
            _current?.Close();
            _current = null;
            ShowNext();
        };
    }

    private NotificationBanner(string title, string body)
    {
        Width = 400;
        SizeToContent = SizeToContent.Height;
        SystemDecorations = SystemDecorations.None;
        Topmost = true;
        ShowInTaskbar = false;
        ShowActivated = false;
        CanResize = false;
        WindowStartupLocation = WindowStartupLocation.Manual;
        Background = Brushes.Transparent;
        Content = new Border
        {
            Background = new SolidColorBrush(Color.Parse("#F21A202B")),
            BorderBrush = new SolidColorBrush(Color.Parse("#50B7AA")),
            BorderThickness = new Thickness(2),
            CornerRadius = new CornerRadius(8),
            Padding = new Thickness(20, 14),
            Child = new StackPanel
            {
                Spacing = 5,
                Children =
                {
                    new TextBlock { Text = title, Foreground = Brushes.White, FontWeight = FontWeight.Bold, FontSize = 17, TextWrapping = TextWrapping.Wrap },
                    new TextBlock { Text = body, Foreground = Brushes.White, FontSize = 14, TextWrapping = TextWrapping.Wrap, MaxLines = 4, TextTrimming = TextTrimming.CharacterEllipsis }
                }
            }
        };
    }

    public static void Enqueue(string title, string body) => Dispatcher.UIThread.Post(() =>
    {
        if (_stopped) return;
        Services.NavSoundService.Play("notify");
        Pending.Enqueue((title, body));
        if (_current == null) ShowNext();
    });

    public static void Shutdown()
    {
        _stopped = true;
        Timer.Stop();
        Pending.Clear();
        _current?.Close();
        _current = null;
    }

    private static void ShowNext()
    {
        if (Pending.Count == 0) return;
        var (title, body) = Pending.Dequeue();
        var banner = new NotificationBanner(title, body);
        _current = banner;
        if (banner.Screens.Primary is { } screen)
        {
            var area = screen.WorkingArea;
            banner.Position = new PixelPoint(area.Right - (int)((banner.Width + 24) * screen.Scaling),
                area.Y + (int)(24 * screen.Scaling));
        }
        banner.Show();
        Timer.Start();
    }
}
