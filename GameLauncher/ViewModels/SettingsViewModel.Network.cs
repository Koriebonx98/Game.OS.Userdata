using System;
using System.Collections.ObjectModel;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using GameLauncher.Services;

namespace GameLauncher.ViewModels;

public sealed class WifiRowVm
{
    public WifiRowVm(WifiNetworkInfo n) { Info = n; }
    public WifiNetworkInfo Info { get; }
    public string Ssid => Info.Ssid;
    public string Detail => $"{(Info.IsOpen ? "Open" : Info.Security)}  ·  {Info.Signal}%{(Info.Connected ? "  ·  Connected" : "")}";
    public string Bars => Info.Signal >= 75 ? "▂▄▆█" : Info.Signal >= 50 ? "▂▄▆" : Info.Signal >= 25 ? "▂▄" : "▂";
    public string Lock => Info.IsOpen ? "" : "🔒";
}

public sealed class BluetoothRowVm
{
    public BluetoothRowVm(BluetoothDeviceInfo d) { Info = d; }
    public BluetoothDeviceInfo Info { get; }
    public string Name => Info.Name;
    public string Detail => Info.Connected ? "Connected  ·  select to disconnect" : "Not connected  ·  select to connect";
}

public sealed class VpnRowVm
{
    public VpnRowVm(VpnProfileInfo p) { Info = p; }
    public VpnProfileInfo Info { get; }
    public string Name => Info.Name;
    public string Detail => Info.Active ? "Connected  ·  select to disconnect" : "Disconnected  ·  select to connect";
}

public partial class SettingsViewModel
{
    public bool IsNetworkSection => SelectedSection == "network";
    public bool IsAboutSection   => SelectedSection == "about";

    // ── Network ───────────────────────────────────────────────────────────
    [ObservableProperty] private string _networkSummary = "";
    [ObservableProperty] private string _networkStatus = "";
    [ObservableProperty] private bool _isNetworkBusy;
    [ObservableProperty] private string _wifiPassword = "";
    [ObservableProperty] private WifiRowVm? _pendingWifi;
    public bool HasPendingWifi => PendingWifi != null;
    partial void OnPendingWifiChanged(WifiRowVm? value) => OnPropertyChanged(nameof(HasPendingWifi));

    public ObservableCollection<WifiRowVm> WifiNetworks { get; } = new();
    public ObservableCollection<BluetoothRowVm> BluetoothDevices { get; } = new();
    public ObservableCollection<VpnRowVm> VpnProfiles { get; } = new();

    [RelayCommand]
    private async Task RefreshNetworkAsync()
    {
        if (IsNetworkBusy) return;
        IsNetworkBusy = true;
        NetworkStatus = "Scanning…";
        try
        {
            NetworkSummary = await Task.Run(SystemNetworkService.GetConnectionSummary);
            var wifi = await SystemNetworkService.ScanWifiAsync();
            var bt   = await SystemNetworkService.ListBluetoothAsync();
            var vpn  = await SystemNetworkService.ListVpnAsync();
            WifiNetworks.Clear();      foreach (var n in wifi) WifiNetworks.Add(new WifiRowVm(n));
            BluetoothDevices.Clear();  foreach (var d in bt)   BluetoothDevices.Add(new BluetoothRowVm(d));
            VpnProfiles.Clear();       foreach (var p in vpn)  VpnProfiles.Add(new VpnRowVm(p));
            NetworkStatus = $"{wifi.Count} Wi-Fi · {bt.Count} Bluetooth · {vpn.Count} VPN";
        }
        catch (Exception ex) { NetworkStatus = "Scan failed: " + ex.Message; }
        finally { IsNetworkBusy = false; }
    }

    [RelayCommand]
    private async Task SelectWifiAsync(WifiRowVm row)
    {
        if (row.Info.Connected)
        {
            var (_, msg) = await SystemNetworkService.DisconnectWifiAsync();
            NetworkStatus = msg;
            await RefreshNetworkAsync();
            return;
        }
        if (!row.Info.IsOpen)
        {
            PendingWifi = row;
            WifiPassword = "";
            NetworkStatus = $"Enter the password for {row.Ssid}.";
            return;
        }
        await ConnectWifiAsync(row, null);
    }

    [RelayCommand]
    private Task ConfirmWifiAsync() => PendingWifi is { } row ? ConnectWifiAsync(row, WifiPassword) : Task.CompletedTask;

    [RelayCommand]
    private void CancelWifi() { PendingWifi = null; WifiPassword = ""; }

    private async Task ConnectWifiAsync(WifiRowVm row, string? password)
    {
        NetworkStatus = $"Connecting to {row.Ssid}…";
        var (ok, msg) = await SystemNetworkService.ConnectWifiAsync(row.Ssid, password);
        NetworkStatus = msg;
        if (ok) { PendingWifi = null; WifiPassword = ""; await Task.Delay(1500); await RefreshNetworkAsync(); }
    }

    [RelayCommand]
    private async Task ToggleBluetoothAsync(BluetoothRowVm row)
    {
        NetworkStatus = $"{row.Name}…";
        var (_, msg) = await SystemNetworkService.SetBluetoothConnectedAsync(row.Info, !row.Info.Connected);
        NetworkStatus = msg;
        await RefreshNetworkAsync();
    }

    [RelayCommand]
    private async Task ToggleVpnAsync(VpnRowVm row)
    {
        NetworkStatus = $"{row.Name}…";
        var (_, msg) = await SystemNetworkService.SetVpnAsync(row.Info.Name, !row.Info.Active);
        NetworkStatus = msg;
        await RefreshNetworkAsync();
    }

    [RelayCommand]
    private void OpenSystemNetworkSettings(string page) => SystemNetworkService.OpenSystemSettings(page);

    // ── About ─────────────────────────────────────────────────────────────
    public string AboutVersion =>
        (Assembly.GetEntryAssembly()?.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
         ?? Assembly.GetEntryAssembly()?.GetName().Version?.ToString() ?? "1.0").Split('+')[0];
    public string AboutOs      => RuntimeInformation.OSDescription;
    public string AboutRuntime => $"{RuntimeInformation.FrameworkDescription}  ·  {RuntimeInformation.ProcessArchitecture}";
    public string AboutDataFolder => System.IO.Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "GameOS");
    public string AboutInstallFolder => AppContext.BaseDirectory;
    public string AboutDevice  => $"{Environment.MachineName}  ·  {Environment.ProcessorCount} logical cores";
    public string AboutAccount => StoreAccountsService.CurrentUser is { Length: > 0 } u ? u : "Not signed in";
}
