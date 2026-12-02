using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using System.Threading.Tasks;
using Avalonia;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using GameLauncher.Models;
using GameLauncher.Services;

namespace GameLauncher.ViewModels;

/// <summary>One-click theme set for all launcher pages.</summary>
public sealed record XboxSettingsTile(string Group, string Section, string Title, string Glyph);

public sealed record ThemeSet(string Name, string Glyph, string Dashboard, string Games, string Store, string QuickMenu,
                              string GameInfo, string Keyboard, string Login, string Settings = "Default");

/// <summary>
/// View-model for the Settings page.
/// Allows the user to configure per-platform emulators and basic app settings.
/// Each platform can have multiple emulators; the user can add, remove, and reorder them.
/// </summary>
public partial class SettingsViewModel : ViewModelBase
{
    // ── Platform emulator groups ───────────────────────────────────────────
    public ObservableCollection<EmulatorPlatformGroupVm> EmulatorGroups { get; } = new();

    /// <summary>PC network address to enter in the iOS web app.</summary>
    [ObservableProperty] private string _streamAddress = "Loading…";
    /// <summary>PIN required to connect to this PC's stream.</summary>
    [ObservableProperty] private string _streamPin = "Loading…";
    /// <summary>Current status of the PC streaming host.</summary>
    [ObservableProperty] private string _streamHostStatus = "";
    /// <summary>Result of copying a stream connection value.</summary>
    [ObservableProperty] private string _streamCopyStatus = "";
    [ObservableProperty] private int _streamFrameRate = 20;
    [ObservableProperty] private string _streamRelayUrl = "";
    [ObservableProperty] private string _streamRelayKey = "";
    [ObservableProperty] private int _streamMaxWidth = 1280;
    [ObservableProperty] private int _streamJpegQuality = 60;
    [ObservableProperty] private bool _streamAudioEnabled = true;
    public IReadOnlyList<int> StreamFrameRateOptions { get; } = new[] { 10, 15, 20, 30, 60 };
    public IReadOnlyList<int> StreamResolutionOptions { get; } = new[] { 640, 854, 1280, 1920 };
    public IReadOnlyList<int> StreamQualityOptions { get; } = new[] { 35, 50, 60, 75, 90 };

    // ── Application-wide settings ──────────────────────────────────────────
    /// <summary>Check for Games.Database updates on startup.</summary>
    [ObservableProperty] private bool _autoUpdate = true;
    /// <summary>Check for Game.OS launcher updates after login and every 12 hours, downloading them automatically.</summary>
    [ObservableProperty] private bool _appAutoUpdate = true;
    /// <summary>Apply a downloaded update when the launcher exits.</summary>
    [ObservableProperty] private bool _updateOnExit = false;
    /// <summary>Apply a downloaded update when the launcher starts.</summary>
    [ObservableProperty] private bool _updateOnStart = false;
    /// <summary>When true, show "Update available" prompt before updating; when false, update silently.</summary>
    [ObservableProperty] private bool _acceptAutoUpdate = true;
    /// <summary>Current installed Game.OS launcher version (display only).</summary>
    public string AppVersionLabel =>
        Services.LauncherUpdateService.CurrentVersionTag;
    /// <summary>Latest version available from GitHub (populated after a check).</summary>
    [ObservableProperty] private string _latestVersionTag = "";
    /// <summary>Status message shown in the update card after a check or download.</summary>
    [ObservableProperty] private string _updateCheckStatusLabel = "";
    /// <summary>True while an update check or download is in progress.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CheckForUpdateButtonLabel))]
    private bool _isCheckingForUpdate;
    public string CheckForUpdateButtonLabel =>
        IsCheckingForUpdate ? "⏳  Checking…" : "🔍  Check for Update";
    /// <summary>Play the Game.OS intro animation when the launcher starts.</summary>
    [ObservableProperty] private bool _showIntroVideo = true;
    /// <summary>Path to a custom intro video file (empty = use built-in animation).</summary>
    [ObservableProperty] private string _introVideoPath = "";
    [ObservableProperty] private string _mediaLocation = "";
    /// <summary>One backup location per line.</summary>
    [ObservableProperty] private string _gameSavesLocationsText = "";

    [RelayCommand] private void BrowseMediaLocation() => BrowseFolderRequested?.Invoke(p => MediaLocation = p);
    [RelayCommand] private void AddGameSavesLocation() => BrowseFolderRequested?.Invoke(p =>
    {
        var lines = GameSavesLocationsText.Split('\n', System.StringSplitOptions.RemoveEmptyEntries | System.StringSplitOptions.TrimEntries).ToList();
        if (!lines.Contains(p, System.StringComparer.OrdinalIgnoreCase)) lines.Add(p);
        GameSavesLocationsText = string.Join("\n", lines);
    });
    public System.Action<System.Action<string>>? BrowseFolderRequested { get; set; }
    /// <summary>Read the Ryujinx log after each Switch game session.</summary>
    [ObservableProperty] private bool _readSwitchLog = false;
    [ObservableProperty] private bool _appInstallFromSource = false;
    [ObservableProperty] private bool _keepAppSource = true;
    /// <summary>Write all debug output and exceptions to Dev.log next to the exe.</summary>
    [ObservableProperty] private bool _devLogs = false;

    // ── Shell replacement (Windows only) ───────────────────────────────────
    /// <summary>True when Game OS is registered as the Windows shell instead of Explorer.</summary>
    [ObservableProperty] private bool _shellReplace;
    [ObservableProperty] private bool _showShellRestartPrompt;
    [ObservableProperty] private string _shellReplaceStatus = "";
    public bool ShellReplaceSupported => ShellReplacementService.IsSupported;
    private bool _syncingShell;

    partial void OnShellReplaceChanged(bool value)
    {
        if (_syncingShell) return;
        var error = ShellReplacementService.SetEnabled(value);
        if (error != null)
        {
            ShellReplaceStatus = "⚠  " + error;
            _syncingShell = true;
            ShellReplace = !value;
            _syncingShell = false;
            return;
        }
        ShellReplaceStatus = value
            ? "Game OS will replace Explorer as your Windows shell after a restart."
            : "Explorer will be restored as your Windows shell after a restart.";
        ShowShellRestartPrompt = true;
    }

    [RelayCommand]
    private void ConfirmShellRestart()
    {
        ShowShellRestartPrompt = false;
        ShellReplacementService.RestartWindows();
    }

    [RelayCommand]
    private void DismissShellRestart() => ShowShellRestartPrompt = false;

    // ── Game launch settings ───────────────────────────────────────────────
    /// <summary>Minimise Game.OS when a game launches; restore when it exits.</summary>
    [ObservableProperty] private bool _minimizeOnGameLaunch = false;
    /// <summary>Also watch child processes in the game folder (for mod clients like Plutonium).</summary>
    [ObservableProperty] private bool _trackFolderProcesses = true;

    // ── Notification settings ──────────────────────────────────────────────
    /// <summary>Show a toast when a friend comes online.</summary>
    [ObservableProperty] private bool _notifyFriendOnline = true;
    /// <summary>Show a toast when a friend starts playing a game.</summary>
    [ObservableProperty] private bool _notifyFriendGameStart = true;
    [ObservableProperty] private bool _notifyMessages = true;
    [ObservableProperty] private bool _notifyAchievements = true;
    /// <summary>Broadcast to friends when the user starts playing a game.</summary>
    [ObservableProperty] private bool _broadcastGameStart = false;
    /// <summary>Broadcast to friends when the user comes online.</summary>
    [ObservableProperty] private bool _broadcastUserOnline = false;
    /// <summary>Show Steam emulator detection toasts on PC game launch.</summary>
    [ObservableProperty] private bool _notifySteamEmuStatus = false;
    /// <summary>Show Exophase URL/scrape status toasts on game launch.</summary>
    [ObservableProperty] private bool _notifyExophaseStatus = false;

    // ── Developer / Feature flags ──────────────────────────────────────────
    /// <summary>Sync Steam playtime into Game.OS after each Steam import.</summary>
    [ObservableProperty] private bool _enableSteamSync = true;
    /// <summary>Automatically record and sync achievement unlocks from emulator logs.</summary>
    [ObservableProperty] private bool _enableAchievementAutoSync = true;
    /// <summary>Show debug toast notifications for Ryujinx log detection/read status.</summary>
    [ObservableProperty] private bool _notifyRyujinxLogStatus = false;

    // ── Scanner diagnostic logging toggles ─────────────────────────────────
    /// <summary>Log Games-folder scan summary per drive.</summary>
    [ObservableProperty] private bool _logGamesScanner = false;
    /// <summary>Log every individual game found (advanced mode).</summary>
    [ObservableProperty] private bool _logGamesScannerAdvanced = false;
    /// <summary>Log ROMs-folder scan summary per drive / platform.</summary>
    [ObservableProperty] private bool _logRomsScanner = false;
    /// <summary>Log every individual ROM found (advanced mode).</summary>
    [ObservableProperty] private bool _logRomsScannerAdvanced = false;
    /// <summary>Log Repacks-folder scan summary per drive.</summary>
    [ObservableProperty] private bool _logRepacksScanner = false;
    /// <summary>Log every individual repack found (advanced mode).</summary>
    [ObservableProperty] private bool _logRepacksScannerAdvanced = false;
    /// <summary>Log local Steam (ACF + folder) scan activity.</summary>
    [ObservableProperty] private bool _logLocalSteamScanner = false;
    /// <summary>Log Steam Web API import activity.</summary>
    [ObservableProperty] private bool _logSteamApiScanner = false;

    // ── Third-party integration settings (stored locally, never synced) ────
    /// <summary>Steam Web API key — local only.</summary>
    [ObservableProperty] private string _steamApiKey = "";
    /// <summary>Metadata provider keys (SteamGridDB, TheGamesDB, IGDB/Twitch) — local only. Steam's store needs no key.</summary>
    [ObservableProperty] private string _steamGridDbApiKey = "";
    [ObservableProperty] private string _theGamesDbApiKey = "";
    [ObservableProperty] private string _igdbClientId = "";
    [ObservableProperty] private string _igdbClientSecret = "";
    /// <summary>Per-account credentials for the other stores (Epic, GOG, Xbox …); Steam has its own card.</summary>
    public ObservableCollection<StoreAccountRowVm> StoreAccounts { get; } = new();
    /// <summary>Opens a URL in the built-in browser (wired by MainViewModel).</summary>
    public Action<string>? OpenInBrowserAction { get; set; }

    /// <summary>Reloads the Steam fields and store rows for the signed-in account (call on login / logout).</summary>
    public void LoadStoreAccounts()
    {
        var settings = AppSettingsService.Load();
        SteamApiKey = settings.SteamApiKey;
        SteamUserId = settings.SteamUserId;
        StoreAccounts.Clear();
        foreach (var info in StoreAccountsService.Stores.Where(i => i.Name != "Steam"))
        {
            var a = StoreAccountsService.Get(info.Name);
            StoreAccounts.Add(new StoreAccountRowVm(info) { ApiKey = a.ApiKey, UserId = a.UserId, Token = a.Token, OpenLogin = url => OpenInBrowserAction?.Invoke(url) });
        }
    }

    [ObservableProperty] private bool _isSyncingStores;
    [ObservableProperty] private string _storeSyncStatus = "";

    /// <summary>Reads the owned libraries of all configured stores and queues them for the Game.OS games database.</summary>
    [RelayCommand]
    private async Task SyncStoreLibraries()
    {
        if (IsSyncingStores) return;
        Save();
        IsSyncingStores = true;
        StoreSyncStatus = "Syncing store libraries…";
        try { StoreSyncStatus = string.Join("\n", await StoreLibraryFetcher.SyncAllAsync()); }
        catch (Exception ex) { StoreSyncStatus = $"❌ Sync failed: {ex.Message}"; }
        finally { IsSyncingStores = false; }
    }

    private void SaveStoreAccounts()
    {
        if (StoreAccountsService.CurrentUser == null) return;
        foreach (var row in StoreAccounts)
            StoreAccountsService.Set(row.Info.Name, row.ApiKey, row.UserId, row.Token);
    }

    /// <summary>Steam 64-bit User ID (SteamID64) for fetching the owned games library.</summary>
    [ObservableProperty] private string _steamUserId = "";
    /// <summary>True while a Steam library import is in progress.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ImportSteamButtonLabel))]
    private bool _isSteamImporting;
    /// <summary>Label for the Import Steam Library button.</summary>
    public string ImportSteamButtonLabel =>
        IsSteamImporting ? "⏳  Importing…" : "⬇  Import Steam Library";
    /// <summary>Status message shown in the Steam Integration card (success / error).</summary>
    [ObservableProperty] private string _steamImportStatus = "";
    /// <summary>Exophase profile anchor/id (e.g. #2896888) used for per-user achievement pages.</summary>
    [ObservableProperty] private string _exophaseProfileId = "";
    /// <summary>Full path to the ludusavi executable used for per-game save sync.</summary>
    [ObservableProperty] private string _ludusaviPath = "";
    /// <summary>Preserved advanced flag for cloud-save confirmation requirement.</summary>
    [ObservableProperty] private bool _requireCloudSaveConfirmation = false;
    /// <summary>Preserved advanced flag for in-app cloud-save confirmation fallback.</summary>
    [ObservableProperty] private bool _allowCloudSaveInAppFallbackConfirmation = true;
    /// <summary>Enable a system-wide quick-menu hotkey on Windows.</summary>
    [ObservableProperty] private bool _enableGlobalQuickMenuHotkey = false;
    /// <summary>Use the older activating quick-menu overlay behaviour.</summary>
    [ObservableProperty] private bool _compatibilityOverlayMode = false;
    /// <summary>Prefer cached local metadata first for installed games and offline sessions.</summary>
    [ObservableProperty] private bool _preferOfflineCachedMetadata = true;
    /// <summary>True when the local device has not completed the initial setup flow yet.</summary>
    [ObservableProperty] private bool _showFirstRunSetupBanner;
    /// <summary>Selected launcher design theme.</summary>
    [ObservableProperty] private string _designTheme = "Default";
    /// <summary>Available launcher design themes for Settings → Design.</summary>
    public IReadOnlyList<string> AvailableDesignThemes { get; } = DashboardCatalog.Designs;

    /// <summary>One-click full theme sets: every page (dashboard, library, store, quick menu, game info, keyboard, login) in one style.</summary>
    public IReadOnlyList<ThemeSet> ThemeSets => AllThemeSets;
    public static readonly IReadOnlyList<ThemeSet> AllThemeSets = new[]
    {
        new ThemeSet("Game OS", "🎮", "Default", "Default", "Default", "GameOS", "Default", "Default", "Default"),
        new ThemeSet("PlayStation 5", "🟦", "PS5", "PS5", "Sony", "PS5", "PS5", "PS5", "Default"),
        new ThemeSet("PlayStation 6", "🟪", DashboardCatalog.Ps6, "PS6", "Sony", "PS6", "PS6", "PS5", "Default"),
        new ThemeSet("Xbox 360", "🟩", DashboardCatalog.Xb360Og, "Default", "Xbox", "XB360", "Default", "Default", "Xbox"),
        new ThemeSet("Xbox One", "⬛", DashboardCatalog.XbOne, "XBOne", "Xbox", "XBOne", "XBOne", "XBOne", "Xbox", "Xbox One"),
        new ThemeSet("Nintendo Switch", "🟥", "Switch", "Switch", "Nintendo", "Switch", "Switch", "Default", "Default"),
        new ThemeSet("Wii", "⬜", "Wii", "Wii", "Nintendo", "Wii", "Wii", "Default", "Default"),
        new ThemeSet("Steam Big Picture", "🖥", "SteamBPM", "SteamBPM", "Default", "SteamBPM", "SteamBPM", "Default", "Default"),
    };
    [RelayCommand]
    private void ApplyThemeSet(ThemeSet? t)
    {
        if (t == null) return;
        DesignTheme = t.Dashboard; GamesTheme = t.Games; StoreTheme = t.Store; QuickMenuTheme = t.QuickMenu;
        GameInfoTheme = t.GameInfo; KeyboardTheme = t.Keyboard; LoginTheme = t.Login; SettingsTheme = t.Settings;
    }

    /// <summary>Selected Games (library) page layout.</summary>
    [ObservableProperty] private string _gamesTheme = "Default";
    [NotifyPropertyChangedFor(nameof(IsXboxSettingsTheme), nameof(IsDefaultSettingsTheme), nameof(SettingsNavigationWidth))]
    [ObservableProperty] private string _settingsTheme = "Default";
    /// <summary>Selected navigation sound pack; packs are discovered from the Sounds folders.</summary>
    [ObservableProperty] private string _soundTheme = "Default";
    /// <summary>Look of the controller profile screens and the game info controller diagram ("Default" or "Steam").</summary>
    [ObservableProperty] private string _controllerProfileTheme = "Default";
    public IReadOnlyList<string> ControllerProfileThemes { get; } = ControllerProfilesViewModel.Themes;
    public IReadOnlyList<string> AvailableSoundThemes { get; } = NavSoundService.AvailablePacks();
    partial void OnSoundThemeChanged(string value) { NavSoundService.SetPack(value); NavSoundService.Play("select"); }
    public IReadOnlyList<string> AvailableSettingsThemes { get; } = new[] { "Default", "Xbox One" };
    public bool IsXboxSettingsTheme => SettingsTheme == "Xbox One";
    public bool IsDefaultSettingsTheme => !IsXboxSettingsTheme;
    public Avalonia.Controls.GridLength SettingsNavigationWidth => new(IsXboxSettingsTheme ? 0 : 290);
    public OnScreenKeyboardViewModel SettingsKeyboard { get; } = new();

    [ObservableProperty] private bool _isXboxSettingsDetailOpen;
    partial void OnIsXboxSettingsDetailOpenChanged(bool value)
    {
        if (!value && SelectedSection == "controller") StopControllerPreview();
    }
    [NotifyPropertyChangedFor(nameof(IsXboxGeneral), nameof(IsXboxGames), nameof(IsXboxPersonalisation), nameof(IsXboxDevices), nameof(IsXboxSystem))]
    [ObservableProperty] private string _xboxSettingsGroup = "General";
    public bool IsXboxGeneral => XboxSettingsGroup == "General";
    public bool IsXboxGames => XboxSettingsGroup == "Games";
    public bool IsXboxPersonalisation => XboxSettingsGroup == "Personalisation";
    public bool IsXboxDevices => XboxSettingsGroup == "Devices";
    public bool IsXboxSystem => XboxSettingsGroup == "System";
    public IReadOnlyList<string> XboxSettingsGroups { get; } =
        new[] { "General", "Games", "Personalisation", "Devices", "System" };
    public ObservableCollection<XboxSettingsTile> XboxSettingsTiles { get; } = new();
    private static readonly XboxSettingsTile[] AllXboxSettingsTiles =
    {
        new("General", "app", "App preferences", "⚙"),
        new("General", "account", "Account", "♙"),
        new("General", "notifications", "Notifications", "♧"),
        new("Games", "emulator", "Emulators", "▣"),
        new("Games", "playtime", "Playtime", "◷"),
        new("Games", "downloads", "Downloads", "↓"),
        new("Games", "saves", "Save manager", "▤"),
        new("Games", "sync", "Sync", "↻"),
        new("Personalisation", "design", "Design", "◫"),
        new("Personalisation", "customise", "Customise", "✎"),
        new("Personalisation", "media", "Media", "▷"),
        new("Devices", "network", "Network", "⌁"),
        new("Devices", "controller", "Controller", "⊕"),
        new("Devices", "browser", "Browser", "◎"),
        new("System", "system", "System", "▣"),
        new("System", "developer", "Developer", "⌘"),
        new("System", "about", "About", "ⓘ"),
    };

    partial void OnXboxSettingsGroupChanged(string value) => RefreshXboxSettingsTiles();
    private void RefreshXboxSettingsTiles()
    {
        XboxSettingsTiles.Clear();
        foreach (var tile in AllXboxSettingsTiles.Where(t => t.Group == XboxSettingsGroup))
            XboxSettingsTiles.Add(tile);
    }

    [RelayCommand]
    private void SelectXboxSettingsGroup(string group)
    {
        XboxSettingsGroup = group;
        IsXboxSettingsDetailOpen = false;
    }

    [RelayCommand]
    private void OpenXboxSettingsSection(string section)
    {
        SelectSection(section);
        IsXboxSettingsDetailOpen = true;
    }

    [RelayCommand] private void CloseXboxSettingsSection() => IsXboxSettingsDetailOpen = false;
    /// <summary>Available Games page layouts (see Views/GamesLib).</summary>
    /// <summary>Game Info card layout ("Default" or "PS5").</summary>
    [ObservableProperty] private string _gameInfoTheme = "Default";
    public IReadOnlyList<string> AvailableGameInfoThemes { get; } = new[] { "Default", "PS5", "PS6", "Wii", "Switch", "SteamBPM", "XBOne" };
    /// <summary>Movies &amp; TV page design.</summary>
    [ObservableProperty] private string _moviesTvTheme = "Default";
    public IReadOnlyList<string> AvailableMoviesTvThemes { get; } = new[] { "Default", "Cinema", "Prime", "AppleTV", "Kodi" };
    private static string NormaliseMoviesTvTheme(string? value) => value?.Trim().ToLowerInvariant() switch
    {
        "cinema" or "netflix" => "Cinema",
        "prime" => "Prime",
        "appletv" or "apple tv" => "AppleTV",
        "kodi" => "Kodi",
        _ => "Default",
    };

    private static string NormaliseMusicTheme(string? value) => value?.Trim().ToLowerInvariant() switch
    {
        "spotify" => "Spotify",
        "itunes" => "iTunes",
        "vlc" => "VLC",
        _ => "Default",
    };

    /// <summary>Music page design.</summary>
    [ObservableProperty] private string _musicTheme = "Default";
    public IReadOnlyList<string> AvailableMusicThemes { get; } = new[] { "Default", "Spotify", "iTunes", "VLC" };
    // ── Settings → Media ──
    [ObservableProperty] private int  _mediaSkipSeconds = 10;

    // ── Game / ROM metadata providers and scanner ───────────────────────────
    public IReadOnlyList<string> AvailableMetadataProviders { get; } = new[] { "Games.Database", "Cache only" };
    public IReadOnlyList<int> AvailableScanIntervals { get; } = new[] { 0, 15, 30, 60, 120, 240 };
    [ObservableProperty] private string _gameMetadataProvider = "Games.Database";
    [ObservableProperty] private string _romMetadataProvider = "Games.Database";
    [ObservableProperty] private int _gameScanIntervalMinutes = 60;

    // ── Quick menu customisation (⚙ next to Quick Menu Style) ───────────────
    private static readonly (string Key, string Label)[] QuickMenuActionDefs =
    {
        ("home", "Home"), ("screenshot", "Screenshot"), ("record", "Record screen"), ("keyboard", "On-screen keyboard"),
        ("achievements", "Achievements"), ("settings", "Settings"),
    };
    public ObservableCollection<DashboardAssetToggleVm> QuickMenuActionToggles { get; } = new();

    private void LoadQuickMenuToggles(IEnumerable<string>? hidden)
    {
        var off = new HashSet<string>(hidden ?? Array.Empty<string>(), StringComparer.OrdinalIgnoreCase);
        QuickMenuActionToggles.Clear();
        foreach (var (key, label) in QuickMenuActionDefs)
            QuickMenuActionToggles.Add(new DashboardAssetToggleVm(key, label, !off.Contains(key)));
    }
    [ObservableProperty] private bool _showMovieDetails = true;
    [ObservableProperty] private bool _showTvDetails = true;
    [ObservableProperty] private bool _autoPlayNextEpisode = true;
    [ObservableProperty] private bool _musicShuffle;
    [ObservableProperty] private bool _musicRepeat = true;
    [ObservableProperty] private bool _onlineMediaInfo = true;
    [ObservableProperty] private string _mediaInfoSource = "Auto";
    [ObservableProperty] private string _movieInfoSource = "Auto";
    [ObservableProperty] private string _tvInfoSource = "Auto";
    [ObservableProperty] private string _musicInfoSource = "Auto";
    [ObservableProperty] private string _tmdbApiKey = "";
    [ObservableProperty] private string _omdbApiKey = "";
    [ObservableProperty] private string _pipPosition = "Bottom right";
    [ObservableProperty] private string _pipSize = "Medium";
    [ObservableProperty] private bool _resumePlayback = true;
    [ObservableProperty] private int _markWatchedPercent = 90;
    [ObservableProperty] private bool _skipWatchedEpisodes = true;
    [ObservableProperty] private bool _subtitlesEnabled = true;
    [ObservableProperty] private string _subtitleLanguage = "Auto";
    public IReadOnlyList<string> AvailableSubtitleLanguages { get; } = MediaViewModel.SubtitleLanguages;
    private static string PickSource(string? chosen, string? legacy, IReadOnlyList<string> allowed)
    {
        foreach (var c in new[] { chosen, legacy })
            if (!string.IsNullOrWhiteSpace(c) && allowed.Contains(c.Trim(), StringComparer.OrdinalIgnoreCase)) return allowed.First(a => a.Equals(c.Trim(), StringComparison.OrdinalIgnoreCase));
        return "Auto";
    }

    public IReadOnlyList<string> AvailableMovieInfoSources { get; } = new[] { "Auto", "TMDB", "Cinemeta", "OMDb", "iTunes" };
    public IReadOnlyList<string> AvailableTvInfoSources { get; } = new[] { "Auto", "TMDB", "TVmaze", "Cinemeta", "OMDb" };
    public IReadOnlyList<string> AvailableMusicInfoSources { get; } = new[] { "Auto", "iTunes", "Deezer", "MusicBrainz" };
    public IReadOnlyList<string> AvailablePipPositions { get; } = new[] { "Bottom right", "Bottom left", "Top right", "Top left" };
    public IReadOnlyList<string> AvailablePipSizes { get; } = new[] { "Small", "Medium", "Large" };
    public IReadOnlyList<int> AvailableWatchedPercents { get; } = new[] { 80, 85, 90, 95, 98 };
    public string MediaStatsSummary => Services.MediaStatsService.Summary();
    public IReadOnlyList<int> AvailableSkipSeconds { get; } = new[] { 5, 10, 15, 30, 60 };
    /// <summary>On-screen keyboard style ("Default" or "PS5").</summary>
    [ObservableProperty] private string _storeTheme = "Default";
    public IReadOnlyList<string> AvailableStoreThemes { get; } = new[] { "Default", "Sony", "Xbox", "Nintendo" };

    // ── Per-dashboard customisation (⚙ next to the Dashboard drop-down) ───────
    private readonly Dictionary<string, DashboardOptions> _dashboardOptions = new(StringComparer.OrdinalIgnoreCase);
    private bool _loadingDashboardEditor;

    /// <summary>Which ⚙ options panel is open in Settings → Design ("dashboard", "library", …; empty = none).</summary>
    [ObservableProperty] private string _openOptionsPanel = "";
    public bool IsDashboardOptionsOpen => OpenOptionsPanel == "dashboard";
    public bool IsQuickMenuOptionsOpen => OpenOptionsPanel == "quickmenu";
    public bool IsLibraryOptionsOpen => OpenOptionsPanel == "library";
    public bool IsOtherOptionsOpen => !string.IsNullOrEmpty(OpenOptionsPanel) && OpenOptionsPanel is not ("dashboard" or "quickmenu" or "library");

    [ObservableProperty] private bool _libraryShowRecentlyAdded = true;
    [ObservableProperty] private bool _libraryShowRecentlyPlayed = true;
    [ObservableProperty] private bool _libraryShowRecommended = true;
    [ObservableProperty] private bool _libraryShowNotPlayedBadge = true;
    [ObservableProperty] private bool _libraryShowMultiStoreBadge = true;
    [ObservableProperty] private bool _libraryShowPlatformIcons = true;
    partial void OnOpenOptionsPanelChanged(string value)
    {
        OnPropertyChanged(nameof(IsDashboardOptionsOpen));
        OnPropertyChanged(nameof(IsOtherOptionsOpen));
        OnPropertyChanged(nameof(IsQuickMenuOptionsOpen));
        OnPropertyChanged(nameof(IsLibraryOptionsOpen));
    }

    [RelayCommand]
    private void ToggleOptionsPanel(string? key) =>
        OpenOptionsPanel = OpenOptionsPanel == key ? "" : key ?? "";

    /// <summary>Assets (on/off) offered by the dashboard currently selected in the Theme drop-down.</summary>
    public ObservableCollection<DashboardAssetToggleVm> DashboardAssets { get; } = new();
    public IReadOnlyList<string> DashboardAccentPresets { get; } = DashboardCatalog.AccentNames;
    [ObservableProperty] private string _dashboardAccent = "";
    [ObservableProperty] private double _dashboardScale = 1.0;
    [ObservableProperty] private double _dashboardOffsetX;
    [ObservableProperty] private double _dashboardOffsetY;
    public string DashboardOptionsTitle => $"{DesignTheme} dashboard";

    /// <summary>Raised when the open editor changes so the live dashboard can preview (design name, options).</summary>
    public Action<string, DashboardOptions>? DashboardOptionsChanged { get; set; }

    partial void OnDesignThemeChanged(string value)
    {
        OnPropertyChanged(nameof(DashboardOptionsTitle));
        LoadDashboardEditor();
    }
    partial void OnDashboardAccentChanged(string value) => CommitDashboardEditor();
    partial void OnDashboardScaleChanged(double value) => CommitDashboardEditor();
    partial void OnDashboardOffsetXChanged(double value) => CommitDashboardEditor();
    partial void OnDashboardOffsetYChanged(double value) => CommitDashboardEditor();

    private static DashboardOptions CopyOptions(DashboardOptions o) => new()
    {
        Assets = new Dictionary<string, bool>(o.Assets ?? new()),
        AccentColor = o.AccentColor ?? "", Scale = o.Scale <= 0 ? 1.0 : o.Scale,
        OffsetX = o.OffsetX, OffsetY = o.OffsetY,
    };

    private Dictionary<string, DashboardOptions> CloneDashboardOptions() =>
        _dashboardOptions.ToDictionary(kv => kv.Key, kv => CopyOptions(kv.Value), StringComparer.OrdinalIgnoreCase);

    private void LoadDashboardEditor()
    {
        _loadingDashboardEditor = true;
        try
        {
            string design = DashboardCatalog.Normalise(DesignTheme);
            var o = _dashboardOptions.TryGetValue(design, out var existing) ? existing : new DashboardOptions();
            DashboardAssets.Clear();
            foreach (var def in DashboardCatalog.AssetsFor(design))
            {
                var toggle = new DashboardAssetToggleVm(def.Key, def.Label, !o.Assets.TryGetValue(def.Key, out var on) || on);
                toggle.PropertyChanged += (_, _) => CommitDashboardEditor();
                DashboardAssets.Add(toggle);
            }
            DashboardAccent = DashboardCatalog.AccentName(o.AccentColor);
            DashboardScale = Math.Clamp(o.Scale <= 0 ? 1.0 : o.Scale, 0.6, 1.4);
            DashboardOffsetX = o.OffsetX;
            DashboardOffsetY = o.OffsetY;
        }
        finally { _loadingDashboardEditor = false; }
    }

    private void CommitDashboardEditor()
    {
        if (_loadingDashboardEditor) return;
        string design = DashboardCatalog.Normalise(DesignTheme);
        var o = new DashboardOptions
        {
            AccentColor = DashboardCatalog.AccentName(DashboardAccent) is var accent && accent != "Default" ? accent : "",
            Scale = Math.Round(DashboardScale, 2),
            OffsetX = Math.Round(DashboardOffsetX), OffsetY = Math.Round(DashboardOffsetY),
        };
        foreach (var t in DashboardAssets) o.Assets[t.Key] = t.IsOn;
        _dashboardOptions[design] = o;
        DashboardOptionsChanged?.Invoke(design, CopyOptions(o));
    }

    [RelayCommand]
    private void ResetDashboardOptions()
    {
        _dashboardOptions.Remove(DashboardCatalog.Normalise(DesignTheme));
        LoadDashboardEditor();
        CommitDashboardEditor();
        _dashboardOptions.Remove(DashboardCatalog.Normalise(DesignTheme));
    }

    [ObservableProperty] private string _keyboardTheme = "Default";
    [ObservableProperty] private string _loginTheme = "Default";
    public IReadOnlyList<string> AvailableLoginThemes { get; } = new[] { "Default", "Xbox" };
    public IReadOnlyList<string> AvailableKeyboardThemes { get; } = new[] { "Default", "PS5", "XBOne" };
    public IReadOnlyList<string> AvailableGamesThemes { get; } = new[] { "Default", "PS5", "PS6", "Wii", "Switch", "SteamBPM", "XBOne" };

    /// <summary>Selected quick-menu overlay style.</summary>
    [ObservableProperty] private string _quickMenuTheme = "SteamBPM";
    /// <summary>Available quick-menu styles.</summary>
    public IReadOnlyList<string> AvailableQuickMenuThemes { get; } = new[] { "GameOS", "PS5", "PS6", "XB360", "Wii", "Switch", "SteamBPM", "XBOne" };

    /// <summary>
    /// Wired by MainViewModel: invoked when "Import Steam Library" is clicked.
    /// Receives (apiKey, steamUserId) and returns a status string.
    /// Stored in SettingsViewModel so the button command can trigger it.
    /// </summary>
    public Func<string, string, Task<string>>? ImportSteamLibraryAction { get; set; }

    /// <summary>
    /// Wired by MainViewModel: invoked after Save() when a non-empty Steam User ID
    /// is present, to link/verify it on the backend.
    /// Returns <c>null</c> on success or an error message string.
    /// </summary>
    public Func<string, Task<string?>>? LinkSteamIdAction { get; set; }

    [RelayCommand]
    private async Task ImportSteamLibrary()
    {
        if (IsSteamImporting) return;
        if (string.IsNullOrWhiteSpace(SteamApiKey) || string.IsNullOrWhiteSpace(SteamUserId))
        {
            SteamImportStatus = "⚠  Enter a Steam API Key and Steam User ID before importing.";
            return;
        }

        // Save current values before importing so they are persisted
        Save();

        IsSteamImporting  = true;
        SteamImportStatus = "Importing Steam library…";
        try
        {
            if (ImportSteamLibraryAction != null)
                SteamImportStatus = await ImportSteamLibraryAction(SteamApiKey, SteamUserId);
            else
                SteamImportStatus = "⚠  Import not available.";
        }
        catch (Exception ex)
        {
            SteamImportStatus = $"❌  Import failed: {ex.Message}";
        }
        finally
        {
            IsSteamImporting = false;
        }
    }

    /// <summary>
    /// Action wired by MainViewModel to show the "Update available" prompt.
    /// Receives the new version tag; returns true when the user chose to update now.
    /// </summary>
    public Func<string, Task<bool>>? ShowUpdatePromptAction { get; set; }

    /// <summary>
    /// Action wired by MainViewModel to get the current user's username
    /// so the updater can auto-login after applying the update.
    /// </summary>
    public Func<string>? GetCurrentUsernameAction { get; set; }

    /// <summary>Manually checks GitHub for a newer version and downloads if available.</summary>
    [RelayCommand]
    private async Task CheckForUpdate()
    {
        if (IsCheckingForUpdate) return;
        IsCheckingForUpdate = true;
        UpdateCheckStatusLabel = "Checking for update…";
        try
        {
            var result = await Services.LauncherUpdateService.CheckForAppUpdateAsync(force: true)
                .ConfigureAwait(true);
            UpdateCheckStatusLabel = result.Status switch
            {
                Services.UpdateCheckStatus.UpToDate         => $"✅  Already up to date ({result.Tag}).",
                Services.UpdateCheckStatus.Downloaded        => $"⬇  Update {result.Tag} downloaded. Restart to apply.",
                Services.UpdateCheckStatus.AlreadyDownloaded => $"⬇  Update {result.Tag} already downloaded. Restart to apply.",
                Services.UpdateCheckStatus.UpdateAvailable   => $"ℹ  Update {result.Tag} available (no downloadable asset found).",
                Services.UpdateCheckStatus.NoRelease         => "ℹ  No releases found on GitHub.",
                Services.UpdateCheckStatus.Error             => "❌  Check failed. See Dev.log for details.",
                _                                            => "✅  Check complete.",
            };
            if (result.Tag != null)
                LatestVersionTag = result.Tag;
        }
        catch (Exception ex)
        {
            UpdateCheckStatusLabel = $"❌  Check failed: {ex.Message}";
        }
        finally
        {
            IsCheckingForUpdate = false;
        }
    }

    /// <summary>Downloads the latest update (if available) and launches the updater process.</summary>
    [RelayCommand]
    private async Task UpdateNow()
    {
        if (IsCheckingForUpdate) return;
        IsCheckingForUpdate = true;
        UpdateCheckStatusLabel = "Downloading update…";
        try
        {
            var result = await Services.LauncherUpdateService.CheckForAppUpdateAsync(force: true)
                .ConfigureAwait(true);

            if (result.Status == Services.UpdateCheckStatus.UpToDate)
            {
                UpdateCheckStatusLabel = $"✅  Already on the latest version ({result.Tag}).";
                return;
            }

            if (result.IsUpdateDownloaded && result.FilePath != null)
            {
                UpdateCheckStatusLabel = $"🚀  Launching updater for {result.Tag}…";
                string? username = GetCurrentUsernameAction?.Invoke();
                Services.LauncherUpdateService.LaunchUpdater(result.FilePath, username);
            }
            else
            {
                UpdateCheckStatusLabel = result.Status == Services.UpdateCheckStatus.UpdateAvailable
                    ? $"ℹ  Update {result.Tag} found but no downloadable asset is attached."
                    : "❌  Could not download the update. Check your connection.";
            }
        }
        catch (Exception ex)
        {
            UpdateCheckStatusLabel = $"❌  Update failed: {ex.Message}";
        }
        finally
        {
            IsCheckingForUpdate = false;
        }
    }

    /// <summary>Opens the Steam API key page in the system browser.</summary>
    [RelayCommand]
    private void OpenSteamApiKeyPage()
    {
        try
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
            {
                FileName        = "https://steamcommunity.com/dev/apikey",
                UseShellExecute = true,
            });
        }
        catch { /* best-effort */ }
    }

    /// <summary>
    /// Fires one of each toast notification type with dummy data so the developer
    /// can verify that toasts appear correctly without running a real game session.
    /// Notifications are staggered by 400 ms so Windows does not throttle them.
    /// </summary>
    [RelayCommand]
    private async System.Threading.Tasks.Task TestToastNotifications()
    {
        Services.NotificationService.ShowAchievementUnlockedNotification("Test Achievement", "Test Game");
        await System.Threading.Tasks.Task.Delay(400);
        Services.NotificationService.ShowFriendOnlineNotification("TestFriend");
        await System.Threading.Tasks.Task.Delay(400);
        Services.NotificationService.ShowGameSessionStartedNotification("Test Game");
        await System.Threading.Tasks.Task.Delay(400);
        Services.NotificationService.ShowSessionEndedNotification("Test Game", 42);
        await System.Threading.Tasks.Task.Delay(400);
        Services.NotificationService.ShowMessageNotification("TestFriend", "Hello from Game.OS!");
    }

    // ── Developer: Test Update flow ────────────────────────────────────────
    /// <summary>True while a test-update download is in progress.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(TestUpdateButtonLabel))]
    private bool _isTestUpdating;
    public string TestUpdateButtonLabel =>
        IsTestUpdating ? "⏳  Downloading…" : "🔄  Test Update";
    /// <summary>Status message shown in the test-update dev card.</summary>
    [ObservableProperty] private string _testUpdateStatusLabel = "";

    /// <summary>
    /// Downloads the latest GitHub release asset (bypassing the version check) and
    /// launches the updater so the developer can verify the full update flow end-to-end.
    /// </summary>
    [RelayCommand]
    private async System.Threading.Tasks.Task TestUpdate()
    {
        if (IsTestUpdating) return;
        IsTestUpdating = true;
        TestUpdateStatusLabel = "Downloading latest release…";
        try
        {
            // Force download even if the remote version is not newer.
            var result = await Services.LauncherUpdateService
                .CheckForAppUpdateAsync(force: true)
                .ConfigureAwait(true);

            if (result.IsUpdateDownloaded && result.FilePath != null)
            {
                TestUpdateStatusLabel = $"✅  Downloaded {result.Tag}. Launching updater…";
                string? username = GetCurrentUsernameAction?.Invoke();
                Services.LauncherUpdateService.LaunchUpdater(result.FilePath, username);
            }
            else if (result.Status == Services.UpdateCheckStatus.UpToDate)
            {
                // Already up-to-date means no new download was made.
                // Try to find any previously downloaded update zip next to the exe.
                string exeDir = System.IO.Path.GetDirectoryName(
                    System.Reflection.Assembly.GetEntryAssembly()?.Location ?? "") ?? "";
                var zips = System.IO.Directory.GetFiles(exeDir, "GameOS-Update-*.zip");
                if (zips.Length > 0)
                {
                    string zipPath = zips[^1]; // most-recently matched
                    TestUpdateStatusLabel = $"✅  Using cached update ({System.IO.Path.GetFileName(zipPath)}). Launching updater…";
                    string? username = GetCurrentUsernameAction?.Invoke();
                    Services.LauncherUpdateService.LaunchUpdater(zipPath, username);
                }
                else
                {
                    TestUpdateStatusLabel = $"ℹ  Already on the latest version ({result.Tag}). No update file to test with.";
                }
            }
            else
            {
                TestUpdateStatusLabel = result.Status switch
                {
                    Services.UpdateCheckStatus.NoRelease   => "ℹ  No releases found on GitHub.",
                    Services.UpdateCheckStatus.UpdateAvailable => $"ℹ  {result.Tag} available but has no downloadable asset.",
                    Services.UpdateCheckStatus.Error       => "❌  Download failed. Check Dev.log.",
                    _                                      => $"ℹ  Status: {result.Status}.",
                };
            }
        }
        catch (Exception ex)
        {
            TestUpdateStatusLabel = $"❌  Test failed: {ex.Message}";
        }
        finally
        {
            IsTestUpdating = false;
        }
    }

    // ── Active settings section (Steam-style left-nav) ────────────────────
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsAppSection))]
    [NotifyPropertyChangedFor(nameof(IsEmulatorSection))]
    [NotifyPropertyChangedFor(nameof(IsPlaytimeSection))]
    [NotifyPropertyChangedFor(nameof(IsSyncSection))]
    [NotifyPropertyChangedFor(nameof(IsSavesSection))]
    [NotifyPropertyChangedFor(nameof(IsAccountSection))]
    [NotifyPropertyChangedFor(nameof(IsCustomiseSection))]
    [NotifyPropertyChangedFor(nameof(IsDesignSection))]
    [NotifyPropertyChangedFor(nameof(IsMediaSection))]
    [NotifyPropertyChangedFor(nameof(IsSystemSection))]
    [NotifyPropertyChangedFor(nameof(IsNotificationsSection))]
    [NotifyPropertyChangedFor(nameof(IsDeveloperSection))]
    [NotifyPropertyChangedFor(nameof(IsControllerSection))]
    [NotifyPropertyChangedFor(nameof(IsBrowserSection))]
    [NotifyPropertyChangedFor(nameof(IsDownloadsSection))]
    [NotifyPropertyChangedFor(nameof(IsNetworkSection))]
    [NotifyPropertyChangedFor(nameof(IsAboutSection))]
    private string _selectedSection = "app";

    public bool IsAppSection           => SelectedSection == "app";
    public bool IsEmulatorSection      => SelectedSection == "emulator";
    public bool IsPlaytimeSection      => SelectedSection == "playtime";
    public bool IsSyncSection          => SelectedSection == "sync";
    public bool IsSavesSection         => SelectedSection == "saves";

    // ── Save manager ──
    private readonly List<SaveManagerRow> _allSaveRows = new();
    public ObservableCollection<SaveManagerRow> SaveRows { get; } = new();
    [ObservableProperty] private string _saveSearch = "";
    partial void OnSaveSearchChanged(string value) => RefreshSaveRows();
    private void RefreshSaveRows()
    {
        SaveRows.Clear();
        foreach (var r in _allSaveRows.Where(r => string.IsNullOrWhiteSpace(SaveSearch)
                     || r.Title.Contains(SaveSearch, StringComparison.OrdinalIgnoreCase)))
            SaveRows.Add(r);
    }
    public bool IsAccountSection       => SelectedSection == "account";
    public bool IsCustomiseSection     => SelectedSection == "customise";
    public bool IsDesignSection        => SelectedSection == "design";
    public bool IsMediaSection         => SelectedSection == "media";
    public bool IsSystemSection        => SelectedSection == "system";
    public bool IsNotificationsSection => SelectedSection == "notifications";
    public bool IsDeveloperSection     => SelectedSection == "developer";
    public bool IsControllerSection    => SelectedSection == "controller";
    public bool IsBrowserSection       => SelectedSection == "browser";
    public bool IsDownloadsSection     => SelectedSection == "downloads";

    public Models.BrowserSettings  Browser   { get; private set; } = new();
    public Models.DownloadSettings Downloads { get; private set; } = new();

    [ObservableProperty] private string _adBlockStatus = $"{Services.AdBlockService.RuleCount} filter rules loaded";
    [ObservableProperty] private bool _isUpdatingFilters;

    [RelayCommand]
    private async Task UpdateFilterListsAsync()
    {
        if (IsUpdatingFilters) return;
        IsUpdatingFilters = true;
        AdBlockStatus = "Downloading filter lists…";
        try
        {
            int n = await Services.AdBlockService.UpdateListsAsync();
            AdBlockStatus = $"{n} filter rules loaded";
        }
        catch (Exception ex) { AdBlockStatus = "Update failed: " + ex.Message; }
        finally { IsUpdatingFilters = false; }
    }

    [NotifyPropertyChangedFor(nameof(IsAppPage0), nameof(IsAppPage1), nameof(IsAppPage2), nameof(IsAppPage3))]
    [ObservableProperty] private int _appPage;
    public bool IsAppPage0 => AppPage == 0;
    public bool IsAppPage1 => AppPage == 1;
    public bool IsAppPage2 => AppPage == 2;
    public bool IsAppPage3 => AppPage == 3;
    [RelayCommand] private void SelectAppPage(string? page) { if (int.TryParse(page, out var n)) AppPage = Math.Clamp(n, 0, 3); }

    [RelayCommand]
    private void SelectSection(string section)
    {
        SelectedSection = section;
        if (IsXboxSettingsTheme && AllXboxSettingsTiles.FirstOrDefault(t => t.Section == section) is { } tile)
            XboxSettingsGroup = tile.Group;
        if (section == "network") _ = RefreshNetworkAsync();
        if (section == "about") { OnPropertyChanged(nameof(AboutAccount)); }
        if (section == "controller")
            StartControllerPreview();
        else
            StopControllerPreview();
    }

    // ── Controller Preview section ────────────────────────────────────────
    /// <summary>True when an XInput controller is connected.</summary>
    [ObservableProperty] private bool   _ctrlConnected;
    /// <summary>Short status string shown below the visual preview.</summary>
    [ObservableProperty] private string _ctrlStatusText = "No controller detected.";

    // Face buttons
    [ObservableProperty] private bool _ctrlBtnA;
    [ObservableProperty] private bool _ctrlBtnB;
    [ObservableProperty] private bool _ctrlBtnX;
    [ObservableProperty] private bool _ctrlBtnY;

    // Shoulder / Trigger
    [ObservableProperty] private bool _ctrlLbDown;
    [ObservableProperty] private bool _ctrlRbDown;
    [ObservableProperty] private bool _ctrlLtDown;
    [ObservableProperty] private bool _ctrlRtDown;

    // D-Pad
    [ObservableProperty] private bool _ctrlDpadUpDown;
    [ObservableProperty] private bool _ctrlDpadDownDown;
    [ObservableProperty] private bool _ctrlDpadLeftDown;
    [ObservableProperty] private bool _ctrlDpadRightDown;

    // Center buttons
    [ObservableProperty] private bool _ctrlStartDown;
    [ObservableProperty] private bool _ctrlBackDown;
    [ObservableProperty] private bool _ctrlGuideDown;

    // Stick clicks
    [ObservableProperty] private bool _ctrlLsDown;
    [ObservableProperty] private bool _ctrlRsDown;

    // Stick axis indicators (true = deflected in that direction)
    [ObservableProperty] private bool _ctrlLStickUp;
    [ObservableProperty] private bool _ctrlLStickDown;
    [ObservableProperty] private bool _ctrlLStickLeft;
    [ObservableProperty] private bool _ctrlLStickRight;
    [ObservableProperty] private bool _ctrlRStickUp;
    [ObservableProperty] private bool _ctrlRStickDown;
    [ObservableProperty] private bool _ctrlRStickLeft;
    [ObservableProperty] private bool _ctrlRStickRight;

    // Raw trigger values 0-255 for display
    [ObservableProperty] private int _ctrlLtValue;
    [ObservableProperty] private int _ctrlRtValue;

    private Avalonia.Threading.DispatcherTimer? _ctrlPreviewTimer;
    private int  _ctrlConnectedIndex  = -1;
    private bool _ctrlXInputAvailable = true;

    private void StartControllerPreview()
    {
        if (!OperatingSystem.IsWindows()) { CtrlStatusText = "Controller preview requires Windows."; return; }
        if (_ctrlPreviewTimer?.IsEnabled == true) return;
        _ctrlPreviewTimer ??= new Avalonia.Threading.DispatcherTimer
        {
            Interval = TimeSpan.FromMilliseconds(50)
        };
        _ctrlPreviewTimer.Tick += OnCtrlPreviewTick;
        _ctrlPreviewTimer.Start();
    }

    private void StopControllerPreview()
    {
        if (_ctrlPreviewTimer == null) return;
        _ctrlPreviewTimer.Tick -= OnCtrlPreviewTick;
        _ctrlPreviewTimer.Stop();
        ClearCtrlState();
    }

    private void OnCtrlPreviewTick(object? sender, EventArgs e)
    {
        if (!_ctrlXInputAvailable) return;
        try
        {
            // Re-scan for a connected controller when none cached
            if (_ctrlConnectedIndex < 0)
            {
                for (int i = 0; i < 4; i++)
                {
                    if (NativeMethods.XInputGetState((uint)i, out _) == 0)
                    {
                        _ctrlConnectedIndex = i;
                        break;
                    }
                }
            }

            if (_ctrlConnectedIndex < 0)
            {
                CtrlConnected = false;
                CtrlStatusText = "No controller detected. Connect an XInput (Xbox) controller.";
                ClearCtrlState();
                return;
            }

            uint result = NativeMethods.XInputGetState((uint)_ctrlConnectedIndex, out var state);
            if (result != 0)
            {
                _ctrlConnectedIndex = -1;
                CtrlConnected = false;
                CtrlStatusText = "Controller disconnected.";
                ClearCtrlState();
                return;
            }

            CtrlConnected = true;
            CtrlStatusText = $"Controller #{_ctrlConnectedIndex + 1} connected — press any button to test.";
            UpdateCtrlState(state.Gamepad);
        }
        catch (DllNotFoundException)
        {
            _ctrlXInputAvailable = false;
            CtrlStatusText = "XInput not available on this system.";
        }
        catch
        {
            // Transient — try again next tick
        }
    }

    private void UpdateCtrlState(NativeMethods.XINPUT_GAMEPAD gp)
    {
        ushort b = gp.wButtons;
        // XInput bitmasks (matching NativeMethods / XInputService)
        CtrlDpadUpDown    = (b & 0x0001) != 0;
        CtrlDpadDownDown  = (b & 0x0002) != 0;
        CtrlDpadLeftDown  = (b & 0x0004) != 0;
        CtrlDpadRightDown = (b & 0x0008) != 0;
        CtrlStartDown     = (b & 0x0010) != 0;
        CtrlBackDown      = (b & 0x0020) != 0;
        CtrlLsDown        = (b & 0x0040) != 0;
        CtrlRsDown        = (b & 0x0080) != 0;
        CtrlLbDown        = (b & 0x0100) != 0;
        CtrlRbDown        = (b & 0x0200) != 0;
        CtrlGuideDown     = (b & 0x0400) != 0;
        CtrlBtnA          = (b & 0x1000) != 0;
        CtrlBtnB          = (b & 0x2000) != 0;
        CtrlBtnX          = (b & 0x4000) != 0;
        CtrlBtnY          = (b & 0x8000) != 0;

        const byte   trigThres = 30;
        const short  deadZone  = 8000;

        CtrlLtDown  = gp.bLeftTrigger  >= trigThres;
        CtrlRtDown  = gp.bRightTrigger >= trigThres;
        CtrlLtValue = gp.bLeftTrigger;
        CtrlRtValue = gp.bRightTrigger;

        CtrlLStickUp    = gp.sThumbLY >  deadZone;
        CtrlLStickDown  = gp.sThumbLY < -deadZone;
        CtrlLStickLeft  = gp.sThumbLX < -deadZone;
        CtrlLStickRight = gp.sThumbLX >  deadZone;
        CtrlRStickUp    = gp.sThumbRY >  deadZone;
        CtrlRStickDown  = gp.sThumbRY < -deadZone;
        CtrlRStickLeft  = gp.sThumbRX < -deadZone;
        CtrlRStickRight = gp.sThumbRX >  deadZone;
    }

    private void ClearCtrlState()
    {
        CtrlBtnA = CtrlBtnB = CtrlBtnX = CtrlBtnY = false;
        CtrlLbDown = CtrlRbDown = CtrlLtDown = CtrlRtDown = false;
        CtrlDpadUpDown = CtrlDpadDownDown = CtrlDpadLeftDown = CtrlDpadRightDown = false;
        CtrlStartDown  = CtrlBackDown = CtrlGuideDown = false;
        CtrlLsDown     = CtrlRsDown  = false;
        CtrlLStickUp   = CtrlLStickDown = CtrlLStickLeft = CtrlLStickRight = false;
        CtrlRStickUp   = CtrlRStickDown = CtrlRStickLeft = CtrlRStickRight = false;
        CtrlLtValue    = CtrlRtValue = 0;
    }

    // ── Account section ────────────────────────────────────────────────────
    [ObservableProperty] private string _accountUsername   = "";
    [ObservableProperty] private string _accountEmail      = "";
    [ObservableProperty] private string _accountMemberSince = "";
    [ObservableProperty] private int    _accountGamesCount;

    /// <summary>First character of AccountUsername, upper-cased, for the avatar circle.</summary>
    public string AccountAvatarInitial =>
        AccountUsername.Length > 0 ? AccountUsername[0].ToString().ToUpper() : "?";

    partial void OnAccountUsernameChanged(string value) =>
        OnPropertyChanged(nameof(AccountAvatarInitial));

    // ── Offline account activation ─────────────────────────────────────────
    [ObservableProperty] private bool   _isLocalAccount;
    [ObservableProperty] private string _activateUsername = "";
    [ObservableProperty] private string _activateEmail = "";
    [ObservableProperty] private string _activatePassword = "";
    [ObservableProperty] private string _activateConfirm = "";
    [ObservableProperty] private string _activateStatus = "";
    [ObservableProperty] private bool   _isActivating;

    /// <summary>Wired by MainViewModel: (username, email, password) → error message, or null on success.</summary>
    public Func<string, string, string, Task<string?>>? ActivateAccountAction { get; set; }

    [RelayCommand]
    private async Task ActivateAccount()
    {
        if (ActivateAccountAction == null || IsActivating) return;
        if (ActivatePassword != ActivateConfirm) { ActivateStatus = "Passwords do not match."; return; }
        IsActivating = true;
        ActivateStatus = "Activating and syncing your local data…";
        try { ActivateStatus = await ActivateAccountAction(ActivateUsername, ActivateEmail, ActivatePassword) ?? ""; }
        finally { IsActivating = false; }
        if (ActivateStatus.Length == 0) { ActivatePassword = ActivateConfirm = ""; }
    }

    /// <summary>
    /// Populates the Account section with data from the logged-in user's profile.
    /// Called by MainViewModel after a successful login.
    /// </summary>
    public void LoadAccount(UserProfile profile, List<Game> library)
    {
        AccountUsername   = profile.Username;
        IsLocalAccount    = Services.LocalAccountService.IsLocal(profile.Username);
        if (IsLocalAccount) { ActivateUsername = profile.Username; ActivateStatus = ""; }
        AccountEmail      = !string.IsNullOrEmpty(profile.Email) ? profile.Email : "—";
        AccountGamesCount = library.Count;
        _allSaveRows.Clear();
        _allSaveRows.AddRange(library
            .GroupBy(g => (g.Platform ?? "") + "|" + g.Title, StringComparer.OrdinalIgnoreCase).Select(g => g.First())
            .OrderBy(g => g.Title, StringComparer.OrdinalIgnoreCase)
            .Select(g => new SaveManagerRow(g.Title, g.Platform ?? "PC", () => AccountUsername)));
        RefreshSaveRows();
        if (DateTime.TryParse(profile.CreatedAt, System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.RoundtripKind, out var dt))
            AccountMemberSince = dt.ToString("MMMM d, yyyy");
        else
            AccountMemberSince = "—";
    }

    // ── Sync section ───────────────────────────────────────────────────────
    /// <summary>True while a manual sync is in progress.</summary>
    [ObservableProperty] private bool   _isSyncing;
    /// <summary>Human-readable label for the last successful sync time, e.g. "Last synced: 3 minutes ago".</summary>
    [ObservableProperty] private string _lastSyncedLabel = "Last synced: never";

    /// <summary>
    /// Wired by MainViewModel.  Executes an immediate full sync and updates
    /// <see cref="IsSyncing"/> / <see cref="LastSyncedLabel"/>.
    /// </summary>
    public Func<Task>? SyncNowAction { get; set; }

    [RelayCommand]
    private async Task SyncNow()
    {
        if (IsSyncing) return;
        IsSyncing = true;
        try
        {
            if (SyncNowAction != null)
                await SyncNowAction();
        }
        finally
        {
            IsSyncing = false;
        }
    }

    // ── Status message ─────────────────────────────────────────────────────
    [ObservableProperty] private string _statusMessage = "";
    [ObservableProperty] private bool   _isSaveSuccess;

    // ── System section — startup apps ──────────────────────────────────────
    /// <summary>Startup app entries displayed in the System section.</summary>
    public ObservableCollection<StartupAppRowVm> StartupApps { get; } = new();

    /// <summary>Path typed by the user when adding a new custom startup app.</summary>
    [ObservableProperty] private string _newStartupAppPath      = "";
    [ObservableProperty] private string _newStartupAppArgs      = "";
    [ObservableProperty] private string _newStartupAppLabel     = "";

    public SettingsViewModel()
    {
        RefreshXboxSettingsTiles();
        Load();
    }

    [RelayCommand]
    public void RefreshStreamInfo()
    {
        StreamAddress = StreamHostService.AddressText;
        StreamPin = StreamHostService.IsRunning ? StreamHostService.Pin : "Unavailable";
        StreamHostStatus = StreamHostService.StatusText;
        StreamCopyStatus = "";
    }

    [RelayCommand]
    public void RegenerateStreamPin()
    {
        if (StreamHostService.IsRunning) StreamPin = StreamHostService.RegeneratePin();
    }

    [ObservableProperty] private string _streamTestResult = "";

    [RelayCommand]
    public async Task TestStreamConnection()
    {
        StreamTestResult = "Testing…";
        StreamHostService.Configure(StreamFrameRate, StreamMaxWidth, StreamJpegQuality, StreamAudioEnabled);
        StreamTestResult = await StreamHostService.RunLocalTestAsync();
    }

    public void Load()
    {
        EmulatorGroups.Clear();
        foreach (var platform in EmulatorSettingsService.SupportedPlatforms)
        {
            var allSettings = EmulatorSettingsService.LoadAll(platform);
            var group       = new EmulatorPlatformGroupVm(platform, this);
            foreach (var s in allSettings)
                group.Emulators.Add(new EmulatorRowVm(platform, s));
            EmulatorGroups.Add(group);
        }

        var appSettings = AppSettingsService.Load();
        Browser   = appSettings.Browser   ?? new();
        Downloads = appSettings.Downloads ?? new();
        AutoUpdate             = appSettings.AutoUpdate;
        AppAutoUpdate          = appSettings.AppAutoUpdate;
        ShowIntroVideo         = appSettings.ShowIntroVideo;
        LibraryShowRecentlyAdded    = appSettings.LibraryShowRecentlyAdded;
        LibraryShowRecentlyPlayed   = appSettings.LibraryShowRecentlyPlayed;
        LibraryShowRecommended      = appSettings.LibraryShowRecommended;
        LibraryShowNotPlayedBadge   = appSettings.LibraryShowNotPlayedBadge;
        LibraryShowMultiStoreBadge  = appSettings.LibraryShowMultiStoreBadge;
        LibraryShowPlatformIcons    = appSettings.LibraryShowPlatformIcons;
        IntroVideoPath         = appSettings.IntroVideoPath;
        MediaLocation          = appSettings.MediaLocation;
        GameSavesLocationsText = string.Join("\n", appSettings.GameSavesLocations ?? new());
        ReadSwitchLog          = appSettings.ReadSwitchLog;
        AppInstallFromSource   = appSettings.AppInstallMode == "source";
        KeepAppSource          = appSettings.KeepAppSource;
        DevLogs                = appSettings.DevLogs;
        _syncingShell          = true;
        ShellReplace           = ShellReplacementService.IsEnabled();
        _syncingShell          = false;
        MinimizeOnGameLaunch   = appSettings.MinimizeOnGameLaunch;
        TrackFolderProcesses   = appSettings.TrackFolderProcesses;
        NotifyFriendOnline     = appSettings.NotifyFriendOnline;
        NotifyFriendGameStart  = appSettings.NotifyFriendGameStart;
        NotifyMessages         = appSettings.NotifyMessages;
        NotifyAchievements     = appSettings.NotifyAchievements;
        BroadcastGameStart     = appSettings.BroadcastGameStart;
        BroadcastUserOnline    = appSettings.BroadcastUserOnline;
        NotifySteamEmuStatus   = appSettings.NotifySteamEmuStatus;
        NotifyExophaseStatus   = appSettings.NotifyExophaseStatus;
        SteamApiKey            = appSettings.SteamApiKey;
        SteamUserId            = appSettings.SteamUserId;
        SteamGridDbApiKey      = appSettings.SteamGridDbApiKey;
        TheGamesDbApiKey       = appSettings.TheGamesDbApiKey;
        IgdbClientId           = appSettings.IgdbClientId;
        IgdbClientSecret       = appSettings.IgdbClientSecret;
        ExophaseProfileId      = appSettings.ExophaseProfileId;
        LudusaviPath           = appSettings.LudusaviPath;
        RequireCloudSaveConfirmation = appSettings.RequireCloudSaveConfirmation;
        AllowCloudSaveInAppFallbackConfirmation = appSettings.AllowCloudSaveInAppFallbackConfirmation;
        EnableSteamSync        = appSettings.EnableSteamSync;
        EnableAchievementAutoSync = appSettings.EnableAchievementAutoSync;
        NotifyRyujinxLogStatus    = appSettings.NotifyRyujinxLogStatus;
        EnableGlobalQuickMenuHotkey = appSettings.EnableGlobalQuickMenuHotkey;
        CompatibilityOverlayMode   = appSettings.CompatibilityOverlayMode;
        PreferOfflineCachedMetadata = appSettings.PreferOfflineCachedMetadata;
        StreamFrameRate = StreamHostService.ClampFrameRate(appSettings.StreamFrameRate);
        StreamMaxWidth = StreamHostService.ClampMaxWidth(appSettings.StreamMaxWidth);
        StreamJpegQuality = StreamHostService.ClampJpegQuality(appSettings.StreamJpegQuality);
        StreamAudioEnabled = appSettings.StreamAudioEnabled;
        StreamRelayUrl = appSettings.StreamRelayUrl;
        StreamRelayKey = appSettings.StreamRelayKey;
        ShowFirstRunSetupBanner      = !appSettings.HasCompletedFirstRunSetup;
        DesignTheme                = NormaliseDesignTheme(appSettings.DesignTheme);
        GamesTheme                 = NormaliseGamesLibTheme(appSettings.GamesTheme);
        SettingsTheme              = appSettings.SettingsTheme == "Xbox One" ? "Xbox One" : "Default";
        SoundTheme                 = NavSoundService.Normalise(appSettings.SoundTheme);
        NavSoundService.SetPack(SoundTheme);
        ControllerProfileTheme     = ControllerProfilesViewModel.Themes.Contains(appSettings.ControllerProfileTheme) ? appSettings.ControllerProfileTheme : "Default";
        KeyboardTheme              = NormaliseKeyboardTheme(appSettings.KeyboardTheme);
        LoginTheme                 = NormaliseLoginTheme(appSettings.LoginTheme);
        StoreTheme                 = NormaliseStoreTheme(appSettings.StoreTheme);
        MoviesTvTheme              = NormaliseMoviesTvTheme(appSettings.MoviesTvTheme);
        MusicTheme                 = NormaliseMusicTheme(appSettings.MusicTheme);
        MediaSkipSeconds           = appSettings.MediaSkipSeconds > 0 ? appSettings.MediaSkipSeconds : 10;
        GameMetadataProvider       = AvailableMetadataProviders.Contains(appSettings.GameMetadataProvider) ? appSettings.GameMetadataProvider : "Games.Database";
        RomMetadataProvider        = AvailableMetadataProviders.Contains(appSettings.RomMetadataProvider) ? appSettings.RomMetadataProvider : "Games.Database";
        GameScanIntervalMinutes    = AvailableScanIntervals.Contains(appSettings.GameScanIntervalMinutes) ? appSettings.GameScanIntervalMinutes : 60;
        LoadQuickMenuToggles(appSettings.QuickMenuHiddenActions);
        ShowMovieDetails           = appSettings.ShowMovieDetails;
        ShowTvDetails              = appSettings.ShowTvDetails;
        AutoPlayNextEpisode        = appSettings.AutoPlayNextEpisode;
        MusicShuffle               = appSettings.MusicShuffle;
        MusicRepeat                = appSettings.MusicRepeat;
        OnlineMediaInfo            = appSettings.OnlineMediaInfo;
        MediaInfoSource            = string.IsNullOrWhiteSpace(appSettings.MediaInfoSource) ? "Auto" : appSettings.MediaInfoSource;
        // A source picked before the per-type split still applies to the types it supports.
        MovieInfoSource            = PickSource(appSettings.MovieInfoSource, appSettings.MediaInfoSource, AvailableMovieInfoSources);
        TvInfoSource               = PickSource(appSettings.TvInfoSource, appSettings.MediaInfoSource, AvailableTvInfoSources);
        MusicInfoSource            = PickSource(appSettings.MusicInfoSource, appSettings.MediaInfoSource, AvailableMusicInfoSources);
        TmdbApiKey                 = appSettings.TmdbApiKey ?? "";
        OmdbApiKey                 = appSettings.OmdbApiKey ?? "";
        PipPosition                = AvailablePipPositions.Contains(appSettings.PipPosition) ? appSettings.PipPosition : "Bottom right";
        PipSize                    = AvailablePipSizes.Contains(appSettings.PipSize) ? appSettings.PipSize : "Medium";
        ResumePlayback             = appSettings.ResumePlayback;
        MarkWatchedPercent         = appSettings.MarkWatchedPercent is >= 50 and <= 100 ? appSettings.MarkWatchedPercent : 90;
        SkipWatchedEpisodes        = appSettings.SkipWatchedEpisodes;
        SubtitlesEnabled           = appSettings.SubtitlesEnabled;
        SubtitleLanguage           = MediaViewModel.SubtitleLanguages.Contains(appSettings.SubtitleLanguage) ? appSettings.SubtitleLanguage : "Auto";
        GameInfoTheme              = NormaliseGameInfoTheme(appSettings.GameInfoTheme);
        QuickMenuTheme             = NormaliseQuickMenuTheme(appSettings.QuickMenuTheme);
        foreach (var kv in appSettings.DashboardOptions)
            _dashboardOptions[DashboardCatalog.Normalise(kv.Key)] = CopyOptions(kv.Value);
        LoadDashboardEditor();
        LogGamesScanner           = appSettings.LogGamesScanner;
        LogGamesScannerAdvanced   = appSettings.LogGamesScannerAdvanced;
        LogRomsScanner            = appSettings.LogRomsScanner;
        LogRomsScannerAdvanced    = appSettings.LogRomsScannerAdvanced;
        LogRepacksScanner         = appSettings.LogRepacksScanner;
        LogRepacksScannerAdvanced = appSettings.LogRepacksScannerAdvanced;
        LogLocalSteamScanner      = appSettings.LogLocalSteamScanner;
        LogSteamApiScanner        = appSettings.LogSteamApiScanner;
        UpdateOnExit              = appSettings.UpdateOnExit;
        UpdateOnStart             = appSettings.UpdateOnStart;
        AcceptAutoUpdate          = appSettings.AcceptAutoUpdate;

        // ── Startup apps: merge saved entries with the built-in presets ──
        LoadStartupApps(appSettings.StartupApps);

        StatusMessage = "";
    }

    /// <summary>
    /// Merges the built-in presets (Steam, Epic, Radmin VPN) with any user-saved entries.
    /// Built-in presets are always present at the top; user custom entries follow.
    /// </summary>
    private void LoadStartupApps(List<Models.StartupAppEntry> saved)
    {
        StartupApps.Clear();

        // Built-in presets — default paths on Windows; user can override
        var presets = new[]
        {
            new Models.StartupAppEntry
            {
                Label    = "Steam",
                Path     = @"C:\Program Files (x86)\Steam\steam.exe",
                IsPreset = true,
                Enabled  = false,
            },
            new Models.StartupAppEntry
            {
                Label    = "Epic Games Launcher",
                Path     = @"C:\Program Files (x86)\Epic Games\Launcher\Portal\Binaries\Win32\EpicGamesLauncher.exe",
                IsPreset = true,
                Enabled  = false,
            },
            new Models.StartupAppEntry
            {
                Label     = "Radmin VPN",
                Path      = @"C:\Program Files (x86)\Radmin VPN\RadminVPN.exe",
                IsPreset  = true,
                Enabled   = false,
            },
        };

        foreach (var preset in presets)
        {
            // Check if the user has a saved version of this preset (matched by Label)
            var savedPreset = saved.FirstOrDefault(s => s.IsPreset &&
                string.Equals(s.Label, preset.Label, StringComparison.OrdinalIgnoreCase));
            if (savedPreset != null)
            {
                // Use the saved preset's values (user may have changed path / enabled state)
                StartupApps.Add(new StartupAppRowVm(savedPreset, this));
            }
            else
            {
                StartupApps.Add(new StartupAppRowVm(preset, this));
            }
        }

        // Custom (non-preset) user entries follow the presets
        foreach (var entry in saved.Where(s => !s.IsPreset))
            StartupApps.Add(new StartupAppRowVm(entry, this));
    }

    [RelayCommand]
    private void AddStartupApp()
    {
        if (string.IsNullOrWhiteSpace(NewStartupAppPath)) return;
        var entry = new Models.StartupAppEntry
        {
            Label     = string.IsNullOrWhiteSpace(NewStartupAppLabel)
                            ? AppLabelFromPath(NewStartupAppPath.Trim())
                            : NewStartupAppLabel.Trim(),
            Path      = NewStartupAppPath.Trim(),
            Arguments = string.IsNullOrWhiteSpace(NewStartupAppArgs) ? null : NewStartupAppArgs.Trim(),
            IsPreset  = false,
            Enabled   = true,
        };
        StartupApps.Add(new StartupAppRowVm(entry, this));
        NewStartupAppPath  = "";
        NewStartupAppArgs  = "";
        NewStartupAppLabel = "";
    }

    // ── safe helper to extract a display name from a file path ───────────────
    private static string AppLabelFromPath(string path)
    {
        try
        {
            var name = System.IO.Path.GetFileNameWithoutExtension(path);
            return string.IsNullOrWhiteSpace(name) ? path : name;
        }
        catch
        {
            return path;
        }
    }

    [RelayCommand]
    private void RemoveStartupApp(StartupAppRowVm? row)
    {
        // Cannot remove built-in presets — only custom entries
        if (row != null && !row.IsPreset)
            StartupApps.Remove(row);
    }

    [RelayCommand]
    private void MoveStartupAppUp(StartupAppRowVm? row)
    {
        if (row == null) return;
        int idx = StartupApps.IndexOf(row);
        if (idx > 0) StartupApps.Move(idx, idx - 1);
    }

    [RelayCommand]
    private void MoveStartupAppDown(StartupAppRowVm? row)
    {
        if (row == null) return;
        int idx = StartupApps.IndexOf(row);
        if (idx >= 0 && idx < StartupApps.Count - 1) StartupApps.Move(idx, idx + 1);
    }

    [RelayCommand]
    private void BrowseStartupApp(StartupAppRowVm? row)
    {
        if (row == null) return;
        BrowseStartupAppRequested?.Invoke(row);
    }

    [RelayCommand]
    private void BrowseNewStartupApp()
    {
        BrowseNewStartupAppRequested?.Invoke();
    }

    /// <summary>Raised when the user clicks Browse… on a startup-app row.</summary>
    public System.Action<StartupAppRowVm>? BrowseStartupAppRequested     { get; set; }
    /// <summary>Raised when the user clicks Browse… for the new startup-app path.</summary>
    public System.Action?                  BrowseNewStartupAppRequested  { get; set; }

    [RelayCommand]
    private void Save()
    {
        SaveStoreAccounts();
        foreach (var group in EmulatorGroups)
        {
            var list = group.Emulators.Select(row => new EmulatorSettings
            {
                Platform     = row.Platform,
                EmulatorPath = row.EmulatorPath,
                Arguments    = string.IsNullOrWhiteSpace(row.Arguments) ? "{rom}" : row.Arguments,
                EmulatorName = row.EmulatorName,
                Enabled      = row.Enabled,
                SaveDataPath   = row.SaveDataPath,
                XeniaProfileId = row.XeniaProfileId.Trim(),
            }).ToList();
            EmulatorSettingsService.SaveAll(group.Platform, list);
        }

        // Favourites are edited from the browser itself, so always keep the stored list.
        Browser.Favourites = AppSettingsService.Load().Browser?.Favourites ?? Browser.Favourites;
        var storedPad = AppSettingsService.Load();
        AppSettingsService.Save(new Models.AppSettings
        {
            // Edited in the Controller Profiles window / game info page, so keep what is stored.
            ControllerAssignments = storedPad.ControllerAssignments,
            ControllerProfileTheme = ControllerProfileTheme,
            Browser               = Browser,
            Downloads             = Downloads,
            AutoUpdate            = AutoUpdate,
            AppAutoUpdate         = AppAutoUpdate,
            UpdateOnExit          = UpdateOnExit,
            UpdateOnStart         = UpdateOnStart,
            AcceptAutoUpdate      = AcceptAutoUpdate,
            StreamFrameRate      = StreamHostService.ClampFrameRate(StreamFrameRate),
            StreamMaxWidth       = StreamHostService.ClampMaxWidth(StreamMaxWidth),
            StreamJpegQuality    = StreamHostService.ClampJpegQuality(StreamJpegQuality),
            StreamAudioEnabled   = StreamAudioEnabled,
            StreamRelayUrl       = (StreamRelayUrl ?? "").Trim(),
            StreamRelayKey       = (StreamRelayKey ?? "").Trim(),
            ShowIntroVideo        = ShowIntroVideo,
            LibraryShowRecentlyAdded   = LibraryShowRecentlyAdded,
            LibraryShowRecentlyPlayed  = LibraryShowRecentlyPlayed,
            LibraryShowRecommended     = LibraryShowRecommended,
            LibraryShowNotPlayedBadge  = LibraryShowNotPlayedBadge,
            LibraryShowMultiStoreBadge = LibraryShowMultiStoreBadge,
            LibraryShowPlatformIcons   = LibraryShowPlatformIcons,
            IntroVideoPath        = IntroVideoPath,
            MediaLocation         = MediaLocation,
            GameSavesLocations    = GameSavesLocationsText.Split(new[] { '\n', '\r' }, System.StringSplitOptions.RemoveEmptyEntries | System.StringSplitOptions.TrimEntries).ToList(),
            HasCompletedFirstRunSetup = true,
            ReadSwitchLog         = ReadSwitchLog,
            AppInstallMode        = AppInstallFromSource ? "source" : "release",
            KeepAppSource         = KeepAppSource,
            DevLogs               = DevLogs,
            MinimizeOnGameLaunch  = MinimizeOnGameLaunch,
            TrackFolderProcesses  = TrackFolderProcesses,
            NotifyFriendOnline    = NotifyFriendOnline,
            NotifyFriendGameStart = NotifyFriendGameStart,
            NotifyMessages        = NotifyMessages,
            NotifyAchievements    = NotifyAchievements,
            BroadcastGameStart    = BroadcastGameStart,
            BroadcastUserOnline   = BroadcastUserOnline,
            NotifySteamEmuStatus  = NotifySteamEmuStatus,
            NotifyExophaseStatus  = NotifyExophaseStatus,
            SteamApiKey           = SteamApiKey,
            SteamUserId           = SteamUserId,
            SteamGridDbApiKey     = SteamGridDbApiKey.Trim(),
            TheGamesDbApiKey      = TheGamesDbApiKey.Trim(),
            IgdbClientId          = IgdbClientId.Trim(),
            IgdbClientSecret      = IgdbClientSecret.Trim(),
            ExophaseProfileId     = NormaliseExophaseProfileId(ExophaseProfileId),
            LudusaviPath          = LudusaviPath.Trim(),
            EnableSteamSync       = EnableSteamSync,
            EnableAchievementAutoSync = EnableAchievementAutoSync,
            NotifyRyujinxLogStatus    = NotifyRyujinxLogStatus,
            EnableGlobalQuickMenuHotkey = EnableGlobalQuickMenuHotkey,
            CompatibilityOverlayMode   = CompatibilityOverlayMode,
            PreferOfflineCachedMetadata = PreferOfflineCachedMetadata,
            DesignTheme                = NormaliseDesignTheme(DesignTheme),
            GamesTheme                 = NormaliseGamesLibTheme(GamesTheme),
            SettingsTheme              = SettingsTheme == "Xbox One" ? "Xbox One" : "Default",
            SoundTheme                 = NavSoundService.Normalise(SoundTheme),
            KeyboardTheme              = NormaliseKeyboardTheme(KeyboardTheme),
            LoginTheme                 = NormaliseLoginTheme(LoginTheme),
            StoreTheme                 = NormaliseStoreTheme(StoreTheme),
            MoviesTvTheme              = NormaliseMoviesTvTheme(MoviesTvTheme),
            MusicTheme                 = NormaliseMusicTheme(MusicTheme),
            MediaSkipSeconds           = MediaSkipSeconds > 0 ? MediaSkipSeconds : 10,
            GameMetadataProvider       = GameMetadataProvider,
            RomMetadataProvider        = RomMetadataProvider,
            GameScanIntervalMinutes    = GameScanIntervalMinutes,
            QuickMenuHiddenActions     = QuickMenuActionToggles.Where(t => !t.IsOn).Select(t => t.Key).ToList(),
            ShowMovieDetails           = ShowMovieDetails,
            ShowTvDetails              = ShowTvDetails,
            AutoPlayNextEpisode        = AutoPlayNextEpisode,
            MusicShuffle               = MusicShuffle,
            MusicRepeat                = MusicRepeat,
            OnlineMediaInfo            = OnlineMediaInfo,
            MediaInfoSource            = MediaInfoSource,
            MovieInfoSource            = MovieInfoSource,
            TvInfoSource               = TvInfoSource,
            MusicInfoSource            = MusicInfoSource,
            TmdbApiKey                 = TmdbApiKey?.Trim() ?? "",
            OmdbApiKey                 = OmdbApiKey?.Trim() ?? "",
            PipPosition                = PipPosition,
            PipSize                    = PipSize,
            ResumePlayback             = ResumePlayback,
            MarkWatchedPercent         = MarkWatchedPercent is >= 50 and <= 100 ? MarkWatchedPercent : 90,
            SkipWatchedEpisodes        = SkipWatchedEpisodes,
            SubtitlesEnabled           = SubtitlesEnabled,
            SubtitleLanguage           = SubtitleLanguage,
            GameInfoTheme              = NormaliseGameInfoTheme(GameInfoTheme),
            DashboardOptions           = CloneDashboardOptions(),
            QuickMenuTheme             = NormaliseQuickMenuTheme(QuickMenuTheme),
            LogGamesScanner           = LogGamesScanner,
            LogGamesScannerAdvanced   = LogGamesScannerAdvanced,
            LogRomsScanner            = LogRomsScanner,
            LogRomsScannerAdvanced    = LogRomsScannerAdvanced,
            LogRepacksScanner         = LogRepacksScanner,
            LogRepacksScannerAdvanced = LogRepacksScannerAdvanced,
            LogLocalSteamScanner      = LogLocalSteamScanner,
            LogSteamApiScanner        = LogSteamApiScanner,
            RequireCloudSaveConfirmation = RequireCloudSaveConfirmation,
            AllowCloudSaveInAppFallbackConfirmation = AllowCloudSaveInAppFallbackConfirmation,
            StartupApps           = StartupApps.Select(r => new Models.StartupAppEntry
            {
                Label     = r.Label,
                Path      = r.Path,
                Arguments = string.IsNullOrWhiteSpace(r.Arguments) ? null : r.Arguments,
                IsPreset  = r.IsPreset,
                Enabled   = r.Enabled,
            }).ToList(),
        });

        StreamHostService.Configure(StreamFrameRate, StreamMaxWidth, StreamJpegQuality, StreamAudioEnabled);
        RefreshStreamInfo();
        StatusMessage = "✅ Settings saved!";
        IsSaveSuccess = true;
        ShowFirstRunSetupBanner = false;
        ExophaseProfileId = NormaliseExophaseProfileId(ExophaseProfileId);
        DesignTheme = NormaliseDesignTheme(DesignTheme);
        (Application.Current as App)?.ApplyDesignTheme(DesignTheme);
        SettingsApplied?.Invoke();

        // Link Steam ID to the current account in the background (prevents duplicate SteamID).
        if (LinkSteamIdAction != null && !string.IsNullOrWhiteSpace(SteamUserId))
        {
            string steamId = SteamUserId.Trim();
            _ = System.Threading.Tasks.Task.Run(async () =>
            {
                try
                {
                    string? err = await LinkSteamIdAction(steamId);
                    if (!string.IsNullOrEmpty(err))
                    {
                        Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                        {
                            StatusMessage = $"⚠ Steam ID: {err}";
                            IsSaveSuccess = false;
                        });
                    }
                }
                catch (Exception ex)
                {
                    Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                    {
                        StatusMessage = $"⚠ Steam ID link error: {ex.Message}";
                        IsSaveSuccess = false;
                    });
                }
            });
        }
    }

    [RelayCommand]
    private void BrowseEmulator(EmulatorRowVm? row)
    {
        if (row == null) return;
        BrowseRequested?.Invoke(row);
    }

    [RelayCommand]
    private void BrowseSaveData(EmulatorRowVm? row)
    {
        if (row == null) return;
        BrowseSaveDataRequested?.Invoke(row);
    }

    [RelayCommand]
    private void BrowseIntroVideo()
    {
        BrowseIntroVideoRequested?.Invoke();
    }

    [RelayCommand]
    private void PickIntroVideoFromGallery()
    {
        PickIntroVideoFromGalleryRequested?.Invoke();
    }

    /// <summary>Raised when the user clicks Browse… on an emulator row.</summary>
    public System.Action<EmulatorRowVm>? BrowseRequested { get; set; }

    /// <summary>Raised when the user clicks Browse… next to the Save Data Path on an emulator row.</summary>
    public System.Action<EmulatorRowVm>? BrowseSaveDataRequested { get; set; }

    /// <summary>Raised when the user clicks Browse… next to the intro video path.</summary>
    public System.Action? BrowseIntroVideoRequested { get; set; }

    /// <summary>Raised when the user clicks the Gallery button to pick an intro video from GitHub.</summary>
    public System.Action? PickIntroVideoFromGalleryRequested { get; set; }

    /// <summary>Raised after settings are persisted so the shell can refresh runtime-only behaviour.</summary>
    public System.Action? SettingsApplied { get; set; }

    private static string NormaliseExophaseProfileId(string value)
    {
        var trimmed = (value ?? "").Trim();
        if (string.IsNullOrEmpty(trimmed)) return "";
        return trimmed.StartsWith("#", StringComparison.Ordinal) ? trimmed : $"#{trimmed}";
    }

    private static string NormaliseDesignTheme(string value) => DashboardCatalog.Normalise(value);

    private static string NormaliseStoreTheme(string value)
    {
        var v = (value ?? "").Trim();
        foreach (var t in new[] { "Sony", "Xbox", "Nintendo" })
            if (string.Equals(v, t, StringComparison.OrdinalIgnoreCase)) return t;
        return "Default";
    }

    private static string NormaliseGamesLibTheme(string value)
    {
        var v = (value ?? "").Trim();
        if (string.Equals(v, "PS6", StringComparison.OrdinalIgnoreCase)) return "PS6";
        if (string.Equals(v, "XBOne", StringComparison.OrdinalIgnoreCase)) return "XBOne";
        if (string.Equals(v, "Wii", StringComparison.OrdinalIgnoreCase)) return "Wii";
        if (string.Equals(v, "Switch", StringComparison.OrdinalIgnoreCase)) return "Switch";
        if (string.Equals(v, "SteamBPM", StringComparison.OrdinalIgnoreCase)) return "SteamBPM";
        return NormaliseGamesTheme(value);
    }

    private static string NormaliseGameInfoTheme(string value)
    {
        var v = (value ?? "").Trim();
        if (string.Equals(v, "PS6", StringComparison.OrdinalIgnoreCase)) return "PS6";
        if (string.Equals(v, "XBOne", StringComparison.OrdinalIgnoreCase)) return "XBOne";
        if (string.Equals(v, "Wii", StringComparison.OrdinalIgnoreCase)) return "Wii";
        if (string.Equals(v, "Switch", StringComparison.OrdinalIgnoreCase)) return "Switch";
        if (string.Equals(v, "SteamBPM", StringComparison.OrdinalIgnoreCase)) return "SteamBPM";
        return NormaliseGamesTheme(value);
    }

    private static string NormaliseLoginTheme(string value) =>
        string.Equals((value ?? "").Trim(), "Xbox", StringComparison.OrdinalIgnoreCase) ? "Xbox" : "Default";

    private static string NormaliseKeyboardTheme(string value) =>
        string.Equals((value ?? "").Trim(), "XBOne", StringComparison.OrdinalIgnoreCase) ? "XBOne" : NormaliseGamesTheme(value);

    private static string NormaliseGamesTheme(string value) =>
        string.Equals((value ?? "").Trim(), "PS5", StringComparison.OrdinalIgnoreCase) ? "PS5" : "Default";

    private static string NormaliseQuickMenuTheme(string value)
    {
        var v = (value ?? "").Trim();
        if (string.Equals(v, "XB360", StringComparison.OrdinalIgnoreCase)) return "XB360";
        if (string.Equals(v, "GameOS", StringComparison.OrdinalIgnoreCase)) return "GameOS";
        if (string.Equals(v, "Wii", StringComparison.OrdinalIgnoreCase)) return "Wii";
        if (string.Equals(v, "Switch", StringComparison.OrdinalIgnoreCase)) return "Switch";
        if (string.Equals(v, "SteamBPM", StringComparison.OrdinalIgnoreCase)) return "SteamBPM";
        if (string.Equals(v, "XBOne", StringComparison.OrdinalIgnoreCase)) return "XBOne";
        if (string.Equals(v, "PS6", StringComparison.OrdinalIgnoreCase)) return "PS6";
        if (string.Equals(v, "PS5", StringComparison.OrdinalIgnoreCase)) return "PS5";
        return "SteamBPM";
    }
}

/// <summary>
/// View-model for a platform group in the emulator settings grid.
/// Contains 1-N <see cref="EmulatorRowVm"/> entries that can be added or removed.
/// </summary>
public partial class StoreAccountRowVm : ViewModelBase
{
    public StoreInfo Info { get; }
    public Action<string>? OpenLogin { get; set; }
    [ObservableProperty] private string _apiKey = "";
    [ObservableProperty] private string _userId = "";
    [ObservableProperty] private string _token = "";

    public StoreAccountRowVm(StoreInfo info) { Info = info; }

    public string Title => $"{Info.Icon}  {Info.Name}";
    public bool HasApiKey => Info.ApiKeyLabel.Length > 0;
    public bool HasUserId => Info.UserIdLabel.Length > 0;
    public bool HasToken => Info.TokenLabel.Length > 0;

    [RelayCommand] private void LogIn() => OpenLogin?.Invoke(Info.LoginUrl);
}

public partial class EmulatorPlatformGroupVm : ViewModelBase
{
    private readonly SettingsViewModel _parent;

    public string Platform { get; }
    public ObservableCollection<EmulatorRowVm> Emulators { get; } = new();

    public EmulatorPlatformGroupVm(string platform, SettingsViewModel parent)
    {
        Platform = platform;
        _parent  = parent;
    }

    [RelayCommand]
    private void AddEmulator()
    {
        Emulators.Add(new EmulatorRowVm(Platform, new EmulatorSettings
        {
            Platform  = Platform,
            Arguments = "{rom}",
            Enabled   = true,
        }));
    }

    [RelayCommand]
    private void RemoveEmulator(EmulatorRowVm? row)
    {
        if (row != null && Emulators.Count > 1)
            Emulators.Remove(row);
        // Note: removing the last emulator entry is intentionally blocked to ensure
        // the platform always has at least one (possibly empty) configuration row.
    }
}

/// <summary>Editable row in the emulator settings grid.</summary>
public partial class EmulatorRowVm : ViewModelBase
{
    public string Platform { get; }

    [ObservableProperty] private string _emulatorPath = "";
    [ObservableProperty] private string _arguments    = "{rom}";
    [ObservableProperty] private string _emulatorName = "";
    [ObservableProperty] private bool   _enabled      = true;
    [ObservableProperty] private string _saveDataPath   = "";
    [ObservableProperty] private string _xeniaProfileId = "";

    // ── "···" configure panel ──
    [ObservableProperty] private bool   _isConfigOpen;
    [ObservableProperty] private bool   _lanModeOn;
    [ObservableProperty] private string _configStatus = "";
    public bool SupportsLan => Services.EmulatorLanService.IsSupported(EmulatorPath);
    public bool HasLanModeSwitch => SupportsLan && System.IO.Path.GetFileNameWithoutExtension(EmulatorPath ?? "").StartsWith("ry", System.StringComparison.OrdinalIgnoreCase);

    partial void OnEmulatorPathChanged(string value)
    {
        OnPropertyChanged(nameof(SupportsLan));
        OnPropertyChanged(nameof(HasLanModeSwitch));
    }

    [RelayCommand]
    private void ToggleConfig()
    {
        IsConfigOpen = !IsConfigOpen;
        if (IsConfigOpen) { LanModeOn = Services.EmulatorLanService.IsLanModeOn(EmulatorPath); ConfigStatus = ""; }
    }

    [RelayCommand]
    private void ApplyLanMode()
    {
        bool want = !LanModeOn;
        if (Services.EmulatorLanService.TrySetLanMode(EmulatorPath, want, out var err))
        { LanModeOn = want; ConfigStatus = want ? "LAN multiplayer is on. Game OS picks the virtual LAN adapter when you launch from a room." : "LAN multiplayer is off."; }
        else ConfigStatus = err;
    }

    [RelayCommand]
    private void OpenConfigFolder()
    {
        var dir = Services.EmulatorLanService.ConfigFolder(EmulatorPath);
        if (dir == null || !System.IO.Directory.Exists(dir)) { ConfigStatus = "Config folder not found. Open the emulator once first."; return; }
        try { System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(dir) { UseShellExecute = true }); }
        catch (System.Exception ex) { ConfigStatus = ex.Message; }
    }

    [RelayCommand]
    private void OpenEmulator()
    {
        try { System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(EmulatorPath) { UseShellExecute = true, WorkingDirectory = System.IO.Path.GetDirectoryName(EmulatorPath) ?? "" }); }
        catch (System.Exception ex) { ConfigStatus = ex.Message; }
    }

    public EmulatorRowVm(string platform, EmulatorSettings settings)
    {
        Platform       = platform;
        EmulatorPath   = settings.EmulatorPath;
        Arguments      = settings.Arguments;
        EmulatorName   = settings.EmulatorName;
        Enabled        = settings.Enabled;
        SaveDataPath   = settings.SaveDataPath;
        XeniaProfileId = settings.XeniaProfileId;
    }
}

/// <summary>Editable row in the System ▸ Startup Apps list.</summary>
public partial class StartupAppRowVm : ViewModelBase
{
    private readonly SettingsViewModel _parent;

    /// <summary>True for the built-in Steam / Epic / Radmin presets; these cannot be removed.</summary>
    public bool IsPreset { get; }

    [ObservableProperty] private string  _label     = "";
    [ObservableProperty] private string  _path      = "";
    [ObservableProperty] private string  _arguments = "";
    [ObservableProperty] private bool    _enabled;

    public StartupAppRowVm(Models.StartupAppEntry entry, SettingsViewModel parent)
    {
        _parent   = parent;
        IsPreset  = entry.IsPreset;
        Label     = entry.Label;
        Path      = entry.Path;
        Arguments = entry.Arguments ?? "";
        Enabled   = entry.Enabled;
    }
}
