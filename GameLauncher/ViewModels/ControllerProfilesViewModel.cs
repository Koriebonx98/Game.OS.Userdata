using System;
using System.Collections.ObjectModel;
using System.Linq;
using System.Threading.Tasks;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using GameLauncher.Models;
using GameLauncher.Services;

namespace GameLauncher.ViewModels;

/// <summary>One physical controller slot and the global profile assigned to it.</summary>
public sealed partial class ControllerSlotVm : ObservableObject
{
    public int Slot { get; }
    public string Label => $"Controller {Slot + 1}";
    public ObservableCollection<string> ProfileNames { get; }
    [ObservableProperty] private string _assigned;
    [ObservableProperty] private bool _isConnected;

    public ControllerSlotVm(int slot, ObservableCollection<string> names, string assigned)
    {
        Slot = slot; ProfileNames = names; _assigned = assigned;
    }

    partial void OnAssignedChanged(string value)
    {
        if (!string.IsNullOrEmpty(value)) ControllerProfileService.SetAssignment(Slot, value);
    }
}

public sealed record SteamConfigVm(SteamControllerConfigService.FoundConfig Config)
{
    public string Title => Config.Title;
    public string Origin => Config.Origin;
}

public sealed partial class ControllerProfilesViewModel : ObservableObject
{
    public static readonly string[] Themes = { "Default", "Steam" };

    public ObservableCollection<string> ProfileNames { get; } = new();
    public ObservableCollection<ControllerSlotVm> Slots { get; } = new();
    public ObservableCollection<SteamConfigVm> SteamConfigs { get; } = new();

    [ObservableProperty] private string? _selectedProfile;
    [ObservableProperty] private string _theme = "Default";
    [ObservableProperty] private string _downloadUrl = "";
    [ObservableProperty] private string _status = "";
    [ObservableProperty] private bool _isBusy;

    public Action<string?>? EditRequested { get; set; }
    public Action<string>? ThemeChanged { get; set; }

    public ControllerProfilesViewModel()
    {
        var settings = AppSettingsService.Load();
        _theme = Themes.Contains(settings.ControllerProfileTheme) ? settings.ControllerProfileTheme : "Default";
        RefreshProfiles();
        for (int i = 0; i < 4; i++)
        {
            settings.ControllerAssignments.TryGetValue(i.ToString(), out var name);
            Slots.Add(new ControllerSlotVm(i, ProfileNames,
                string.IsNullOrWhiteSpace(name) || !ProfileNames.Contains(name) ? ControllerProfileService.DefaultName : name));
        }
        ScanSteam();
    }

    partial void OnThemeChanged(string value)
    {
        var s = AppSettingsService.Load();
        s.ControllerProfileTheme = value;
        AppSettingsService.Save(s);
        ThemeChanged?.Invoke(value);
    }

    public void RefreshProfiles()
    {
        var keep = SelectedProfile;
        // Clearing the shared list makes every slot combo box write null back; remember and restore the choices.
        var assigned = Slots.Select(s => s.Assigned).ToList();
        try
        {
            ProfileNames.Clear();
            foreach (var p in ControllerProfileService.LoadGlobalProfiles()) ProfileNames.Add(p.ProfileName);
        }
        catch (Exception ex) { Status = "Could not load controller profiles: " + ex.Message; }
        if (ProfileNames.Count == 0) ProfileNames.Add(ControllerProfileService.DefaultName);
        for (int i = 0; i < Slots.Count; i++)
            Slots[i].Assigned = ProfileNames.Contains(assigned[i]) ? assigned[i] : ControllerProfileService.DefaultName;
        SelectedProfile = keep != null && ProfileNames.Contains(keep) ? keep : ProfileNames.FirstOrDefault();
    }

    [RelayCommand]
    private void ScanSteam()
    {
        SteamConfigs.Clear();
        try
        {
            foreach (var c in SteamControllerConfigService.FindLocalConfigs().OrderBy(c => c.Title))
                SteamConfigs.Add(new SteamConfigVm(c));
        }
        catch (Exception ex) { DevLogService.Log("[Controller] Steam config scan failed: " + ex.Message); }
        Status = SteamConfigs.Count == 0
            ? "No Steam controller configs found on this PC. Paste a direct .vdf link below to download one."
            : $"Found {SteamConfigs.Count} Steam controller config(s).";
    }

    [RelayCommand]
    private void ImportSteam(SteamConfigVm? item)
    {
        if (item == null) return;
        try { Save(SteamControllerConfigService.ImportFile(item.Config.Path)); }
        catch (Exception ex) { Status = "Import failed: " + ex.Message; }
    }

    [RelayCommand]
    private async Task DownloadAsync()
    {
        if (IsBusy) return;
        IsBusy = true;
        try { Save(await SteamControllerConfigService.DownloadAsync(DownloadUrl)); DownloadUrl = ""; }
        catch (Exception ex) { Status = "Download failed: " + ex.Message; }
        finally { IsBusy = false; }
    }

    private void Save(ControllerProfile profile)
    {
        ControllerProfileService.AddOrUpdateProfile(ControllerProfileService.GlobalPlatform, ControllerProfileService.GlobalTitle, profile);
        RefreshProfiles();
        SelectedProfile = profile.ProfileName;
        Status = $"Imported \"{profile.ProfileName}\".";
    }

    [RelayCommand] private void New() => EditRequested?.Invoke(null);
    [RelayCommand] private void Edit() { if (SelectedProfile != null) EditRequested?.Invoke(SelectedProfile); }

    [RelayCommand]
    private void Delete()
    {
        if (SelectedProfile is not { } name || name is ControllerProfileService.DefaultName or "Steam Gamepad") return;
        ControllerProfileService.DeleteProfile(ControllerProfileService.GlobalPlatform, ControllerProfileService.GlobalTitle, name, "");
        foreach (var s in Slots.Where(s => s.Assigned == name)) s.Assigned = ControllerProfileService.DefaultName;
        RefreshProfiles();
    }
}
