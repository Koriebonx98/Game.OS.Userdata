using Avalonia.Controls;
using Avalonia.Media;
using GameLauncher.Services;
using GameLauncher.ViewModels;

namespace GameLauncher.Views;

public partial class ControllerProfilesWindow : Window
{
    public ControllerProfilesWindow()
    {
        InitializeComponent();
        var vm = new ControllerProfilesViewModel();
        DataContext = vm;
        vm.ThemeChanged = ApplyTheme;
        vm.EditRequested = name =>
        {
            ControllerConfigWindow.OpenForProfile(
                ControllerProfileService.GlobalPlatform, ControllerProfileService.GlobalTitle,
                StoreAccountsService.CurrentUser ?? "", name, this);
        };
        Activated += (_, _) => vm.RefreshProfiles();
        ApplyTheme(vm.Theme);
    }

    private void ApplyTheme(string theme)
    {
        var steam = theme == "Steam";
        Resources["CpBg"]     = Brush.Parse(steam ? "#171a21" : "#0d1117");
        Resources["CpPanel"]  = Brush.Parse(steam ? "#1b2838" : "#161b22");
        Resources["CpAccent"] = Brush.Parse(steam ? "#66c0f4" : "#58a6ff");
        Resources["CpText"]   = Brush.Parse(steam ? "#c7d5e0" : "#e6edf3");
        Resources["CpMuted"]  = Brush.Parse(steam ? "#8f98a0" : "#8b949e");
    }
}
