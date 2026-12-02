using Avalonia.Controls;

namespace GameLauncher.Views.SettingsLib;

public partial class DefaultSettings : UserControl
{
    public DefaultSettings()
    {
        InitializeComponent();
    }

    private void OnOpenControllerProfilesClicked(object? sender, Avalonia.Interactivity.RoutedEventArgs e)
    {
        var window = new GameLauncher.Views.ControllerProfilesWindow();
        if (TopLevel.GetTopLevel(this) is Window owner) _ = window.ShowDialog(owner);
        else window.Show();
    }

    private async void OnCopyStreamAddressClicked(object? sender, Avalonia.Interactivity.RoutedEventArgs e) =>
        await CopyStreamValueAsync(vm => vm.StreamAddress);

    private async void OnCopyStreamPinClicked(object? sender, Avalonia.Interactivity.RoutedEventArgs e) =>
        await CopyStreamValueAsync(vm => vm.StreamPin);

    private async System.Threading.Tasks.Task CopyStreamValueAsync(System.Func<GameLauncher.ViewModels.SettingsViewModel, string> getValue)
    {
        if (DataContext is not GameLauncher.ViewModels.SettingsViewModel vm ||
            TopLevel.GetTopLevel(this)?.Clipboard is not { } clipboard)
            return;

        try
        {
            await clipboard.SetTextAsync(getValue(vm));
            vm.StreamCopyStatus = "Copied to clipboard.";
        }
        catch
        {
            vm.StreamCopyStatus = "Could not access the clipboard.";
        }
    }
}
