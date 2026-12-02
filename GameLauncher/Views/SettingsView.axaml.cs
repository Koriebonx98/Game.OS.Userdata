using System;
using Avalonia.Controls;
using GameLauncher.ViewModels;

namespace GameLauncher.Views;

public partial class SettingsView : UserControl
{
    public SettingsView()
    {
        InitializeComponent();
        DataContextChanged += OnDataContextChanged;
    }

    private void OnDataContextChanged(object? sender, System.EventArgs e)
    {
        if (DataContext is SettingsViewModel vm)
        {
            vm.PickIntroVideoFromGalleryRequested = OnPickIntroVideoFromGalleryRequested;
        }
    }

    private async void OnPickIntroVideoFromGalleryRequested()
    {
        var ownerWindow = TopLevel.GetTopLevel(this) as Window;
        if (ownerWindow == null) return;

        var picker = new IntroVideoPickerWindow();
        var result = await picker.ShowDialog<string?>(ownerWindow);

        if (!string.IsNullOrEmpty(result) && DataContext is SettingsViewModel vm)
            vm.IntroVideoPath = result;
    }

}
