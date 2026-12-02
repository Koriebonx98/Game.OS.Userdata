using System;
using System.ComponentModel;
using Avalonia.Controls;
using Avalonia.Media;
using GameLauncher.ViewModels;

namespace GameLauncher.Views;

public partial class DashboardView : UserControl
{
    private DashboardOptionsVm? _options;

    public DashboardView()
    {
        InitializeComponent();
        AddDiscoveredDashboards();
        DataContextChanged += (_, _) =>
        {
            if (_options != null) _options.PropertyChanged -= OnOptionsChanged;
            _options = (DataContext as DashboardViewModel)?.Options;
            if (_options != null) _options.PropertyChanged += OnOptionsChanged;
            ApplyOptions();
        };
    }

    private readonly System.Collections.Generic.List<(string Name, Control Control)> _discovered = new();

    // Any Views/DashboardLib/<Name>.Dashboard.axaml UserControl (class <Name>Dashboard) is hosted automatically and
    // shown only while its design is selected.
    private void AddDiscoveredDashboards()
    {
        if (this.FindControl<Grid>("Stage") is not { } stage) return;
        foreach (var (name, type) in DashboardCatalog.DiscoverDashboardTypes())
        {
            if (Activator.CreateInstance(type) is not Control c) continue;
            c.IsVisible = false;
            stage.Children.Add(c);
            _discovered.Add((name, c));
        }
    }

    private void OnOptionsChanged(object? sender, PropertyChangedEventArgs e) => ApplyOptions();

    private void ApplyOptions()
    {
        if (_options == null) return;
        // {DynamicResource DashAccent} in the dashboards follows this brush.
        Resources["DashAccent"] = _options.AccentBrush;
        foreach (var (name, control) in _discovered)
            control.IsVisible = string.Equals(name, _options.Design, StringComparison.OrdinalIgnoreCase);
        if (this.FindControl<Grid>("Stage") is { } stage)
        {
            var group = new TransformGroup();
            group.Children.Add(new ScaleTransform(_options.Scale, _options.Scale));
            group.Children.Add(new TranslateTransform(_options.OffsetX, _options.OffsetY));
            stage.RenderTransform = group;
        }
    }
}
