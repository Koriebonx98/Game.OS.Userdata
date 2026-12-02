using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using System.Windows.Input;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using GameLauncher.Models;
using GameLauncher.Services;

namespace GameLauncher.ViewModels;

/// <summary>One controller button: its mapping plus where it sits on the on-screen controller.</summary>
public partial class ControllerButtonMappingVm : ObservableObject
{
    /// <summary>XInput button name (e.g. "A", "DPadUp", "LeftShoulder").</summary>
    public string ButtonName { get; init; } = "";
    /// <summary>Friendly display label.</summary>
    public string ButtonLabel { get; init; } = "";
    /// <summary>Short text drawn on the on-screen button.</summary>
    public string Glyph { get; init; } = "";
    public double X { get; init; }
    public double Y { get; init; }
    public double Width { get; init; } = 44;
    public double Height { get; init; } = 44;
    public double Radius { get; init; } = 22;
    /// <summary>Accent colour of the glyph (face buttons are colour coded).</summary>
    public string GlyphColor { get; init; } = "#e6edf3";
    public Avalonia.Media.IBrush GlyphBrush => Avalonia.Media.Brush.Parse(GlyphColor);
    public Avalonia.CornerRadius Corner => new(Radius);
    public ICommand? SelectCommand { get; set; }

    [ObservableProperty, NotifyPropertyChangedFor(nameof(PressLabel), nameof(IsMapped))] private string _pressAction = "Empty";
    [ObservableProperty, NotifyPropertyChangedFor(nameof(HoldLabel), nameof(IsMapped), nameof(IsHoldSet))]  private string _holdAction  = "Empty";
    [ObservableProperty] private bool _isSelected;

    public string PressLabel => ControllerConfigViewModel.ActionLabel(PressAction);
    public string HoldLabel  => ControllerConfigViewModel.ActionLabel(HoldAction);
    public bool IsMapped => IsSet(PressAction) || IsSet(HoldAction);
    public bool IsHoldSet => IsSet(HoldAction);

    private static bool IsSet(string a) => !string.IsNullOrWhiteSpace(a) && !string.Equals(a, "Empty", StringComparison.OrdinalIgnoreCase);
}

/// <summary>One choosable output (a key or combo) in the action picker.</summary>
public sealed class ActionTileVm
{
    public string Action { get; }
    public string Label { get; }
    public ICommand ChooseCommand { get; }
    public ActionTileVm(string action, string label, Action<ActionTileVm> onChosen)
    {
        Action = action; Label = label;
        ChooseCommand = new RelayCommand(() => onChosen(this));
    }
}

/// <summary>A group of outputs in the action picker (Letters, Arrows, …).</summary>
public partial class ActionCategoryVm : ObservableObject
{
    public string Name { get; }
    public IReadOnlyList<ActionTileVm> Tiles { get; }
    public ICommand SelectCommand { get; }
    [ObservableProperty] private bool _isSelected;
    public ActionCategoryVm(string name, IReadOnlyList<ActionTileVm> tiles, Action<ActionCategoryVm> onSelected)
    {
        Name = name; Tiles = tiles;
        SelectCommand = new RelayCommand(() => onSelected(this));
    }
}

/// <summary>
/// View-model for the per-game controller configuration window.
/// Mirrors the Steam Input controller mapping screen: each button can be
/// remapped to a key press, key combo, or left empty for native XInput pass-through.
/// Profiles are saved as JSON via <see cref="ControllerProfileService"/>.
/// </summary>
public partial class ControllerConfigViewModel : ViewModelBase
{
    // ── Preset action list (keyboard keys + common combos) shown in the mapping dropdowns ──────

    /// <summary>
    /// Master list of available action strings shown in the Press/Hold combo boxes.
    /// Users can also type any custom value since the boxes are editable.
    /// </summary>
    public static readonly IReadOnlyList<string> ActionPresets = BuildPresets();

    private static IReadOnlyList<string> BuildPresets()
    {
        var list = new List<string>
        {
            // ── Pass-through ──────────────────────────────────────────────────────
            "Empty",

            // ── Common keys ───────────────────────────────────────────────────────
            "Key:Enter",
            "Key:Escape",
            "Key:Space",
            "Key:Tab",
            "Key:Backspace",
            "Key:Delete",
            "Key:Insert",

            // ── Navigation keys ───────────────────────────────────────────────────
            "Key:Up",
            "Key:Down",
            "Key:Left",
            "Key:Right",
            "Key:Home",
            "Key:End",
            "Key:PageUp",
            "Key:PageDown",

            // ── Modifier keys ─────────────────────────────────────────────────────
            "Key:Ctrl",
            "Key:Shift",
            "Key:Alt",
            "Key:Win",

            // ── Function keys ─────────────────────────────────────────────────────
            "Key:F1",  "Key:F2",  "Key:F3",  "Key:F4",
            "Key:F5",  "Key:F6",  "Key:F7",  "Key:F8",
            "Key:F9",  "Key:F10", "Key:F11", "Key:F12",

            // ── Letter keys ───────────────────────────────────────────────────────
            "Key:A","Key:B","Key:C","Key:D","Key:E","Key:F","Key:G","Key:H",
            "Key:I","Key:J","Key:K","Key:L","Key:M","Key:N","Key:O","Key:P",
            "Key:Q","Key:R","Key:S","Key:T","Key:U","Key:V","Key:W","Key:X",
            "Key:Y","Key:Z",

            // ── Digit keys ────────────────────────────────────────────────────────
            "Key:0","Key:1","Key:2","Key:3","Key:4",
            "Key:5","Key:6","Key:7","Key:8","Key:9",

            // ── Numpad keys ───────────────────────────────────────────────────────
            "Key:Numpad0","Key:Numpad1","Key:Numpad2","Key:Numpad3","Key:Numpad4",
            "Key:Numpad5","Key:Numpad6","Key:Numpad7","Key:Numpad8","Key:Numpad9",

            // ── Other keys ────────────────────────────────────────────────────────
            "Key:PrintScreen",
            "Key:Pause",
            "Key:CapsLock",
            "Key:NumLock",
            "Key:ScrollLock",

            // ── Common combos ─────────────────────────────────────────────────────
            "Key:Ctrl+Z",
            "Key:Ctrl+X",
            "Key:Ctrl+C",
            "Key:Ctrl+V",
            "Key:Ctrl+A",
            "Key:Ctrl+S",
            "Key:Ctrl+W",
            "Key:Ctrl+F4",
            "Key:Alt+Enter",
            "Key:Alt+F4",
            "Key:Ctrl+Shift+Esc",
            "Key:Win+D",
            "Key:Win+G",
        };

        return list.AsReadOnly();
    }

    private string _platform = "";
    private string _gameTitle = "";

    // ── Profile metadata ──────────────────────────────────────────────────────
    [ObservableProperty] private string _profileName = "Default";
    [ObservableProperty] private string _description = "";
    [ObservableProperty] private string _authorName  = "";

    // ── Saved profiles list ───────────────────────────────────────────────────
    public ObservableCollection<string> SavedProfileNames { get; } = new();
    [ObservableProperty] private string? _selectedSavedProfile;

    // ── Button mapping rows ───────────────────────────────────────────────────
    public ObservableCollection<ControllerButtonMappingVm> Mappings { get; } = new();

    // ── Status ────────────────────────────────────────────────────────────────
    [ObservableProperty] private string _statusMessage = "";
    [ObservableProperty] private bool   _isDirty;

    // ── Callbacks wired by the code-behind ────────────────────────────────────
    public Action<ControllerProfile>? OnProfileActivated { get; set; }
    public Action? OnClose { get; set; }

    // ── Buttons and their place on the 600x400 on-screen controller ───────────
    internal static ControllerButtonMappingVm[] BuildButtons() => new[]
    {
        Btn("LeftTrigger",   "Left Trigger (LT / L2)",     "LT", 70, 4, 110, 34, 12),
        Btn("LeftShoulder",  "Left Bumper (LB / L1)",      "LB", 70, 44, 110, 30, 12),
        Btn("RightTrigger",  "Right Trigger (RT / R2)",    "RT", 420, 4, 110, 34, 12),
        Btn("RightShoulder", "Right Bumper (RB / R1)",     "RB", 420, 44, 110, 30, 12),
        Btn("LeftThumb",     "Left Stick Click (L3)",      "L3", 105, 105, 62, 62, 31),
        Btn("RightThumb",    "Right Stick Click (R3)",     "R3", 350, 235, 62, 62, 31),
        Btn("DPadUp",        "D-Pad Up",                   "▲", 170, 190, 40, 40, 8),
        Btn("DPadDown",      "D-Pad Down",                 "▼", 170, 270, 40, 40, 8),
        Btn("DPadLeft",      "D-Pad Left",                 "◀", 130, 230, 40, 40, 8),
        Btn("DPadRight",     "D-Pad Right",                "▶", 210, 230, 40, 40, 8),
        Btn("Y",             "Y  (Triangle)",              "Y", 428, 95, 44, 44, 22, "#d29922"),
        Btn("A",             "A  (Cross)",                 "A", 428, 175, 44, 44, 22, "#3fb950"),
        Btn("X",             "X  (Square)",                "X", 388, 135, 44, 44, 22, "#58a6ff"),
        Btn("B",             "B  (Circle)",                "B", 468, 135, 44, 44, 22, "#f85149"),
        Btn("Back",          "Back / View / Select",       "Back", 218, 150, 62, 30, 15),
        Btn("Start",         "Start / Menu",               "Start", 320, 150, 62, 30, 15),
    };

    private static ControllerButtonMappingVm Btn(string name, string label, string glyph,
        double x, double y, double w, double h, double r, string color = "#e6edf3") =>
        new() { ButtonName = name, ButtonLabel = label, Glyph = glyph, X = x, Y = y, Width = w, Height = h, Radius = r, GlyphColor = color };

    /// <summary>"Key:Ctrl+C" → "Ctrl+C"; empty → "Not set".</summary>
    public static string ActionLabel(string? action)
    {
        if (string.IsNullOrWhiteSpace(action) || string.Equals(action, "Empty", StringComparison.OrdinalIgnoreCase)) return "Not set";
        return action.StartsWith("Key:", StringComparison.OrdinalIgnoreCase) ? action[4..] : action;
    }

    public ControllerConfigViewModel()
    {
        foreach (var row in BuildButtons())
        {
            var r = row;
            r.SelectCommand = new RelayCommand(() => SelectButton(r));
            r.PropertyChanged += (_, e) => { if (e.PropertyName != nameof(ControllerButtonMappingVm.IsSelected)) IsDirty = true; };
            Mappings.Add(r);
        }
        BuildCategories();
        SelectButton(Mappings.First(m => m.ButtonName == "A"));
    }

    // ── Public API called by the code-behind ──────────────────────────────────

    /// <summary>Loads all profiles for the given game and sets the first (or Default) profile as active.</summary>
    public void Load(string platform, string gameTitle, string author = "")
    {
        _platform  = platform;
        _gameTitle = gameTitle;
        AuthorName = author;

        RefreshSavedProfiles();

        // Try to load the "Default" profile first; fall back to whatever is first.
        var profiles = ControllerProfileService.LoadProfiles(_platform, _gameTitle);
        var profile = profiles.FirstOrDefault(p =>
            string.Equals(p.ProfileName, "Default", StringComparison.OrdinalIgnoreCase))
            ?? profiles.FirstOrDefault()
            ?? ControllerProfileService.CreateDefaultProfile(author);

        ApplyProfile(profile);
        IsDirty = false;
    }

    /// <summary>
    /// Loads all profiles for the given game and pre-selects the named profile for editing.
    /// Falls back to <see cref="Load(string,string,string)"/> when the named profile is not found.
    /// </summary>
    public void LoadForEdit(string platform, string gameTitle, string author, string profileName)
    {
        _platform  = platform;
        _gameTitle = gameTitle;
        AuthorName = author;

        RefreshSavedProfiles();

        var profiles = ControllerProfileService.LoadProfiles(_platform, _gameTitle);
        var profile  = profiles.FirstOrDefault(p =>
            string.Equals(p.ProfileName, profileName, StringComparison.OrdinalIgnoreCase))
            ?? profiles.FirstOrDefault()
            ?? ControllerProfileService.CreateDefaultProfile(author);

        ApplyProfile(profile);
        IsDirty = false;
        StatusMessage = string.IsNullOrEmpty(profile.ProfileName) ? "" : $"Editing \"{profile.ProfileName}\"";
    }

    // ── Selection + action picker (no typing: pick a button, then pick or press a key) ─────────
    [ObservableProperty] private ControllerButtonMappingVm? _selectedMapping;
    [ObservableProperty] private bool _isPickerOpen;
    [ObservableProperty] private bool _pickingHold;
    [ObservableProperty] private bool _isListening;
    [ObservableProperty] private ActionCategoryVm? _selectedCategory;
    public ObservableCollection<ActionCategoryVm> Categories { get; } = new();
    public string PickerTitle => SelectedMapping == null ? "" : $"{SelectedMapping.ButtonLabel} — {(PickingHold ? "Hold" : "Press")} action";
    /// <summary>Raised when the view should move focus (value = element name).</summary>
    public event Action<string>? FocusRequested;

    partial void OnPickingHoldChanged(bool value) => OnPropertyChanged(nameof(PickerTitle));
    partial void OnSelectedMappingChanged(ControllerButtonMappingVm? value) => OnPropertyChanged(nameof(PickerTitle));

    private void SelectButton(ControllerButtonMappingVm row)
    {
        foreach (var m in Mappings) m.IsSelected = ReferenceEquals(m, row);
        SelectedMapping = row;
        FocusRequested?.Invoke("PressSlot");
    }

    [RelayCommand]
    private void EditPress() => OpenPicker(false);

    [RelayCommand]
    private void EditHold() => OpenPicker(true);

    private void OpenPicker(bool hold)
    {
        if (SelectedMapping == null) return;
        PickingHold = hold;
        IsListening = false;
        SelectCategory(Categories[0]);
        IsPickerOpen = true;
        FocusRequested?.Invoke("PickerFirst");
    }

    public void ClosePicker()
    {
        IsListening = false;
        IsPickerOpen = false;
        FocusRequested?.Invoke(PickingHold ? "HoldSlot" : "PressSlot");
    }

    private void SelectCategory(ActionCategoryVm cat)
    {
        foreach (var c in Categories) c.IsSelected = ReferenceEquals(c, cat);
        SelectedCategory = cat;
    }

    /// <summary>Moves to the next/previous picker category (shoulder buttons on the pad).</summary>
    public void CycleCategory(int delta)
    {
        if (!IsPickerOpen || Categories.Count == 0) return;
        int i = SelectedCategory == null ? 0 : Categories.IndexOf(SelectedCategory);
        SelectCategory(Categories[(i + delta + Categories.Count) % Categories.Count]);
        FocusRequested?.Invoke("PickerFirst");
    }

    private void Assign(string action)
    {
        if (SelectedMapping == null) return;
        if (PickingHold) SelectedMapping.HoldAction = action; else SelectedMapping.PressAction = action;
        StatusMessage = $"{SelectedMapping.ButtonLabel}: {ActionLabel(action)}";
        ClosePicker();
    }

    [RelayCommand]
    private void ListenForKey()
    {
        IsListening = true;
        FocusRequested?.Invoke("Window");
    }

    [RelayCommand]
    private void CancelListening() => IsListening = false;

    /// <summary>Clears the Press and Hold actions of the selected button.</summary>
    [RelayCommand]
    public void ClearSelected()
    {
        if (SelectedMapping == null) return;
        SelectedMapping.PressAction = "Empty";
        SelectedMapping.HoldAction = "Empty";
        StatusMessage = $"{SelectedMapping.ButtonLabel}: cleared";
    }

    [RelayCommand]
    private void ClearPicked() => Assign("Empty");

    /// <summary>Binds the keyboard key (or combo) the user just pressed while "listening".</summary>
    public void CaptureKey(string keyName, string modifiers)
    {
        if (!IsListening) return;
        Assign("Key:" + (modifiers.Length > 0 ? modifiers + "+" : "") + keyName);
    }

    private void BuildCategories()
    {
        ActionTileVm T(string action) => new(action, ActionLabel(action), t => Assign(t.Action));
        ActionCategoryVm C(string name, IEnumerable<string> actions) =>
            new(name, actions.Select(T).ToList(), SelectCategory);
        IEnumerable<string> Keys(params string[] names) => names.Select(n => "Key:" + n);

        Categories.Add(C("Common", Keys("Enter", "Escape", "Space", "Tab", "Backspace", "Delete", "Insert", "Shift", "Ctrl", "Alt")));
        Categories.Add(C("Arrows", Keys("Up", "Down", "Left", "Right", "Home", "End", "PageUp", "PageDown")));
        Categories.Add(C("Letters", Enumerable.Range('A', 26).Select(c => "Key:" + (char)c)));
        Categories.Add(C("Numbers", Enumerable.Range(0, 10).Select(n => "Key:" + n)));
        Categories.Add(C("Function", Enumerable.Range(1, 12).Select(n => "Key:F" + n)));
        Categories.Add(C("Numpad", Enumerable.Range(0, 10).Select(n => "Key:Numpad" + n)));
        Categories.Add(C("Shortcuts", ActionPresets.Where(a => a.Contains('+'))));
        Categories.Add(C("Other", Keys("Win", "PrintScreen", "Pause", "CapsLock", "NumLock", "ScrollLock")));
        SelectCategory(Categories[0]);
    }

    // ── Commands ──────────────────────────────────────────────────────────────

    [RelayCommand]
    private void SaveProfile()
    {
        if (string.IsNullOrWhiteSpace(ProfileName)) { StatusMessage = "Profile name cannot be empty."; return; }

        var profile = BuildCurrentProfile();
        ControllerProfileService.AddOrUpdateProfile(_platform, _gameTitle, profile);
        StatusMessage = $"Profile \"{ProfileName}\" saved.";
        IsDirty = false;
        RefreshSavedProfiles();
        OnProfileActivated?.Invoke(profile);
    }

    [RelayCommand]
    private void LoadSelectedProfile()
    {
        if (string.IsNullOrWhiteSpace(SelectedSavedProfile)) return;

        var profiles = ControllerProfileService.LoadProfiles(_platform, _gameTitle);
        var profile  = profiles.FirstOrDefault(p =>
            string.Equals(p.ProfileName, SelectedSavedProfile, StringComparison.OrdinalIgnoreCase));
        if (profile == null) { StatusMessage = "Profile not found."; return; }

        ApplyProfile(profile);
        IsDirty = false;
        StatusMessage = $"Loaded \"{profile.ProfileName}\".";
    }

    [RelayCommand]
    private void DeleteSelectedProfile()
    {
        if (string.IsNullOrWhiteSpace(SelectedSavedProfile)) return;
        ControllerProfileService.DeleteProfile(_platform, _gameTitle, SelectedSavedProfile, "");
        StatusMessage = $"Deleted \"{SelectedSavedProfile}\".";
        RefreshSavedProfiles();
        SelectedSavedProfile = null;
    }

    [RelayCommand]
    private void ResetToDefault()
    {
        var profile = ControllerProfileService.CreateDefaultProfile(AuthorName);
        ApplyProfile(profile);
        IsDirty = true;
        StatusMessage = "Reset to Default (all mappings cleared).";
    }

    [RelayCommand]
    private void ResetToNavigation()
    {
        var profile = ControllerProfileService.CreateNavigationProfile(AuthorName);
        ApplyProfile(profile);
        IsDirty = true;
        StatusMessage = "Applied Navigation preset.";
    }

    [RelayCommand]
    private void Close() => OnClose?.Invoke();

    // ── Helpers ───────────────────────────────────────────────────────────────

    private void ApplyProfile(ControllerProfile profile)
    {
        ProfileName = profile.ProfileName;
        Description = profile.Description;
        if (!string.IsNullOrEmpty(profile.Author)) AuthorName = profile.Author;

        foreach (var row in Mappings)
        {
            if (profile.Mappings.TryGetValue(row.ButtonName, out var action))
            {
                row.PressAction = action.Press ?? "Empty";
                row.HoldAction  = action.Hold  ?? "Empty";
            }
            else
            {
                row.PressAction = "Empty";
                row.HoldAction  = "Empty";
            }
        }
    }

    private ControllerProfile BuildCurrentProfile()
    {
        var mappings = new Dictionary<string, ControllerButtonAction>();
        foreach (var row in Mappings)
        {
            mappings[row.ButtonName] = new ControllerButtonAction
            {
                Press = string.IsNullOrWhiteSpace(row.PressAction) ? "Empty" : row.PressAction.Trim(),
                Hold  = string.IsNullOrWhiteSpace(row.HoldAction)  ? "Empty" : row.HoldAction.Trim(),
            };
        }

        return new ControllerProfile
        {
            ProfileName  = ProfileName.Trim(),
            Description  = Description?.Trim() ?? "",
            Author       = AuthorName?.Trim() ?? "",
            CreatedAt    = DateTime.UtcNow.ToString("o"),
            Mappings     = mappings,
        };
    }

    private void RefreshSavedProfiles()
    {
        SavedProfileNames.Clear();
        var profiles = ControllerProfileService.LoadProfiles(_platform, _gameTitle);
        foreach (var p in profiles)
            SavedProfileNames.Add(p.ProfileName);
    }
}
