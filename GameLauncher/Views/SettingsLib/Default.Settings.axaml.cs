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
        try
        {
            var window = new GameLauncher.Views.ControllerProfilesWindow();
            if (TopLevel.GetTopLevel(this) is Window owner) _ = window.ShowDialog(owner);
            else window.Show();
        }
        catch (System.Exception ex)
        {
            GameLauncher.Services.DevLogService.Log("[Controller] Could not open the profiles window: " + ex);
            if (DataContext is GameLauncher.ViewModels.SettingsViewModel vm) vm.StreamCopyStatus = "Could not open Controller Profiles: " + ex.Message;
        }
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
