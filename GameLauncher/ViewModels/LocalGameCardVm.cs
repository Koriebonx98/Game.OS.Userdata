using System;
using System.Collections.Generic;
using System.Linq;
using CommunityToolkit.Mvvm.ComponentModel;
using GameLauncher.Models;

namespace GameLauncher.ViewModels;

/// <summary>
/// Unified card view-model for the "My Games" section.
/// Wraps a locally detected game, repack archive, or ROM file so they can be
/// displayed in a single platform-filterable grid with rich cover art from
/// the Games.Database.
/// </summary>
public partial class LocalGameCardVm : ViewModelBase
{
    /// <summary>Display title shown on the card.</summary>
    public string Title    { get; init; } = "";

    /// <summary>
    /// Overridden display title (e.g. resolved from a TitleID via the Games.Database).
    /// When non-null, the UI shows this value instead of <see cref="Title"/>.
    /// </summary>
    [ObservableProperty] private string? _displayTitle;

    /// <summary>The title to show in the UI: DisplayTitle when set, otherwise Title.</summary>
    public string EffectiveTitle => DisplayTitle ?? Title;

    partial void OnDisplayTitleChanged(string? value) => OnPropertyChanged(nameof(EffectiveTitle));

    /// <summary>Stores this game is owned on or installed from (Steam, Epic Games, Repack …), used by the store filter.</summary>
    public HashSet<string> Stores { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    // ── Library shelves / badges (filled on a background thread by LibraryViewModel) ──
    public DateTime AddedUtc      { get; set; }
    public DateTime LastPlayedUtc { get; set; }
    public int      PlayedMinutes { get; set; }
    public bool     NotPlayedBadge { get; set; }
    public bool     MultiStoreBadge { get; set; }
    public bool     ShowPlatformGlyph { get; set; }
    public Avalonia.Media.Geometry? PlatformIcon  => Services.PlatformIcons.GeometryFor(Platform);
    public Avalonia.Media.IBrush?   PlatformBrush => Services.PlatformIcons.BrushFor(Platform);

    private static readonly string[] StoreOrder = { "Steam", "Epic Games", "GOG", "Xbox", "EA", "Ubisoft", "Battle.net", "itch.io" };
    /// <summary>The store shown on the card: the first owned store with an icon, in a stable priority order.</summary>
    private string? PrimaryStore => StoreOrder.FirstOrDefault(Stores.Contains)
        ?? Stores.Where(s => Services.PlatformIcons.KeyFor(s) != null).OrderBy(s => s, StringComparer.OrdinalIgnoreCase).FirstOrDefault();
    public Avalonia.Media.Geometry? StoreIcon  => Services.PlatformIcons.GeometryFor(PrimaryStore);
    public Avalonia.Media.IBrush?   StoreBrush => Services.PlatformIcons.BrushFor(PrimaryStore);
    public bool     HasStoreIcon  => ShowPlatformGlyph && PrimaryStore != null;
    /// <summary>"+N" for the other stores this game is owned on (shown next to the first store icon).</summary>
    public string   ExtraStoresLabel => PrimaryStore == null || Stores.Count <= 1 ? "" : $"+{Stores.Count - 1}";
    public string   StoresList => string.Join(", ", Stores.OrderBy(s => s, StringComparer.OrdinalIgnoreCase));
    public string   StoresBadge   => $"🛒 {Stores.Count}";
    public string   StoresTooltip => "Owned on: " + string.Join(", ", Stores.OrderBy(s => s, StringComparer.OrdinalIgnoreCase));

    /// <summary>Platform tag used by the platform filter ("PC", "PS3", "Switch", etc.).</summary>
    public string Platform { get; init; } = "";

    /// <summary>
    /// Cover art URL enriched asynchronously from the Games.Database.
    /// Null until the background enrichment task populates it.
    /// </summary>
    [ObservableProperty] private string? _coverUrl;

    /// <summary>Gradient placeholder background used while <see cref="CoverUrl"/> is not yet available.</summary>
    [ObservableProperty] private string  _coverGradient = "#0d1117,#1f2937";

    // ── Source objects (exactly one is non-null) ──────────────────────────────

    /// <summary>Non-null when this entry represents a locally installed game folder.</summary>
    public LocalGame?   SourceGame      { get; init; }

    /// <summary>Non-null when this entry represents a ready-to-install repack archive.</summary>
    public LocalRepack? SourceRepack    { get; init; }

    /// <summary>Non-null when this entry represents a ROM file.</summary>
    public LocalRom?    SourceRom       { get; init; }

    /// <summary>Non-null when this entry represents a cloud library game with recorded playtime.</summary>
    public Game?        SourceCloudGame { get; init; }

    /// <summary>
    /// True when the game is physically installed on this PC.
    /// Always true for SourceGame/SourceRom cards.
    /// For SourceCloudGame PC cards: true when a matching local game was found by
    /// SteamAppId or title; false otherwise (shows "Not Installed" badge).
    /// For non-PC cloud entries this is also false but the badge shows "Cloud".
    /// </summary>
    public bool IsInstalledLocal { get; init; } = true;

    // ── Derived badge text / colours ──────────────────────────────────────────

    public string KindLabel =>
        SourceRom    != null ? "ROM"         :
        SourceGame   != null ? "Installed"   :
        SourceRepack != null ? (SourceRepack.IsInstalledGame ? "Installed" : "Not Installed") :
        // A game found locally is never "Cloud"; non-PC entries with no local copy show "Cloud"
        IsInstalledLocal ? "Installed" :
        !string.Equals(Platform, "PC", System.StringComparison.OrdinalIgnoreCase) ? "Cloud" : "Not Installed";

    public string KindBackground =>
        SourceRom    != null ? "#1f3a6e" :
        SourceGame   != null ? "#1a5e34" :
        SourceRepack != null ? (SourceRepack.IsInstalledGame ? "#1a5e34" : "#3d1a1a") :
        IsInstalledLocal ? "#1a5e34" :
        !string.Equals(Platform, "PC", System.StringComparison.OrdinalIgnoreCase) ? "#1a3a6e" : "#3d1a1a";

    public string KindForeground =>
        SourceRom    != null ? "#58a6ff" :
        SourceGame   != null ? "#3fb950" :
        SourceRepack != null ? (SourceRepack.IsInstalledGame ? "#3fb950" : "#f85149") :
        IsInstalledLocal ? "#3fb950" :
        !string.Equals(Platform, "PC", System.StringComparison.OrdinalIgnoreCase) ? "#0ea5e9" : "#f85149";

    /// <summary>Comma-separated region tags for ROM entries (e.g. "Europe, USA"). Empty for non-ROM cards.</summary>
    public string RegionsLabel =>
        SourceRom?.Regions.Count > 0
            ? string.Join(", ", SourceRom.Regions)
            : "";

    /// <summary>True when this repack has an "Update" sub-directory available to install alongside it.</summary>
    public bool HasUpdate => SourceRepack?.HasUpdate == true;

    /// <summary>Per-game playtime label (e.g. "3h 20m played"). Populated when PlaytimeService data is available.</summary>
    [ObservableProperty] private string _playtimeLabel = "";

    /// <summary>
    /// Achievement count label (e.g. "🏆 3"). Populated by MainViewModel after
    /// matching this card against the user's unlocked achievements.
    /// </summary>
    [ObservableProperty] private string _achievementLabel = "";

    /// <summary>True when this card is the keyboard-focused card on the dashboard.</summary>
    [ObservableProperty] private bool _isFocused;

    /// <summary>True when this card is highlighted on the Steam Big Picture dashboard.</summary>
    [ObservableProperty] private bool _isSteamFocused;
}
