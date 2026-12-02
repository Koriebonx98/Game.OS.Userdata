using System;
using System.Collections.ObjectModel;
using System.Linq;
using Avalonia.Media;
using CommunityToolkit.Mvvm.ComponentModel;
using GameLauncher.Models;
using GameLauncher.Services;

namespace GameLauncher.ViewModels;

/// <summary>Read-only Steam-style controller diagram for the game info page: the pad plus what each button does.</summary>
public sealed partial class ControllerDiagramVm : ObservableObject
{
    public static readonly string[] Themes = { "Default", "Steam" };

    public ObservableCollection<ControllerButtonMappingVm> Buttons { get; } = new();
    /// <summary>Buttons that do something, listed beside the diagram.</summary>
    public ObservableCollection<ControllerButtonMappingVm> Legend { get; } = new();

    [ObservableProperty] private string _profileName = "Default";
    [ObservableProperty] private bool _hasMappings;
    [ObservableProperty] private string _summary = "";

    [ObservableProperty, NotifyPropertyChangedFor(nameof(PanelBrush), nameof(BodyBrush), nameof(LineBrush), nameof(AccentBrush), nameof(TextBrush), nameof(MutedBrush))]
    private string _theme = "Default";

    public IBrush PanelBrush  => Brush.Parse(Theme == "Steam" ? "#1b2838" : "#0d1117");
    public IBrush BodyBrush   => Brush.Parse(Theme == "Steam" ? "#2a475e" : "#161b22");
    public IBrush LineBrush   => Brush.Parse(Theme == "Steam" ? "#66c0f4" : "#30363d");
    public IBrush AccentBrush => Brush.Parse(Theme == "Steam" ? "#66c0f4" : "#58a6ff");
    public IBrush TextBrush   => Brush.Parse(Theme == "Steam" ? "#c7d5e0" : "#e6edf3");
    public IBrush MutedBrush  => Brush.Parse(Theme == "Steam" ? "#8f98a0" : "#8b949e");

    public ControllerDiagramVm()
    {
        try
        {
            var saved = AppSettingsService.Load().ControllerProfileTheme;
            _theme = Themes.Contains(saved) ? saved : "Default";
        }
        catch { /* settings unreadable: keep Default */ }
        foreach (var b in ControllerConfigViewModel.BuildButtons()) Buttons.Add(b);
    }

    /// <summary>Saves the look chosen here so the controller profiles window uses it too.</summary>
    partial void OnThemeChanged(string value)
    {
        try
        {
            var s = AppSettingsService.Load();
            if (s.ControllerProfileTheme == value) return;
            s.ControllerProfileTheme = value;
            AppSettingsService.Save(s);
        }
        catch (Exception ex) { DevLogService.Log("[Controller] Could not save the diagram theme: " + ex.Message); }
    }

    /// <summary>Shows what the given profile does; <c>null</c> = the Default pass-through.</summary>
    public void Load(ControllerProfile? profile)
    {
        ProfileName = profile?.ProfileName ?? ControllerProfileService.DefaultName;
        Legend.Clear();
        foreach (var b in Buttons)
        {
            ControllerButtonAction? action = null;
            profile?.Mappings.TryGetValue(b.ButtonName, out action);
            b.PressAction = action?.Press ?? "Empty";
            b.HoldAction = action?.Hold ?? "Empty";
            if (b.IsMapped) Legend.Add(b);
        }
        HasMappings = Legend.Count > 0;
        Summary = HasMappings
            ? $"{Legend.Count} button{(Legend.Count == 1 ? "" : "s")} remapped. Everything else passes straight through to the game."
            : "No remapped buttons: every button passes straight through to the game.";
    }
}
