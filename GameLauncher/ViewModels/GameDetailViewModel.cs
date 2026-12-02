using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text.RegularExpressions;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using GameLauncher.Models;
using GameLauncher.Services;

namespace GameLauncher.ViewModels;

/// <summary>
/// View-model for the game detail overlay, supporting cloud library games,
/// store games, and locally detected games (with multi-drive switching).
/// </summary>
public partial class GameDetailViewModel : ViewModelBase
{
    // ── Display properties ────────────────────────────────────────────────────
    [ObservableProperty] private string  _title        = "";
    [ObservableProperty] private string  _platform     = "";

    /// <summary>Stores this game is owned on, shown as icons next to the platform badge.</summary>
    public ObservableCollection<StoreChipVm> StoreChips { get; } = new();
    public bool HasStoreChips => StoreChips.Count > 0;
    public bool HasPlatformIcon => Services.PlatformIcons.KeyFor(Platform) != null;
    public Avalonia.Media.Geometry? PlatformIcon => Services.PlatformIcons.GeometryFor(Platform);
    partial void OnPlatformChanged(string value) { OnPropertyChanged(nameof(PlatformIcon)); OnPropertyChanged(nameof(HasPlatformIcon)); }

    public void SetOwnedStores(IEnumerable<string>? stores)
    {
        StoreChips.Clear();
        foreach (var st in (stores ?? Array.Empty<string>()).OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
            StoreChips.Add(new StoreChipVm(st));
        OnPropertyChanged(nameof(HasStoreChips));
    }
    [ObservableProperty] private string  _genre        = "";
    [ObservableProperty] private string  _description  = "";
    [ObservableProperty] private string  _ratingStars  = "";
    [ObservableProperty] private string? _price;
    [ObservableProperty] private string? _releaseYear;
    [ObservableProperty] private string? _coverUrl;
    [ObservableProperty] private string? _coverGradient;

    // ── Per-game playtime ─────────────────────────────────────────────────────
    /// <summary>Human-readable playtime for this specific game, e.g. "3h 20m".</summary>
    [ObservableProperty] private string _playtimeLabel = "";
    [ObservableProperty] private bool   _hasPlaytime;

    // ── Regions / Language (for ROM games) ───────────────────────────────────
    [ObservableProperty] private string  _regionsLabel  = "";
    [ObservableProperty] private bool    _hasRegions;

    // ── Store page link ───────────────────────────────────────────────────────
    [ObservableProperty] private string? _storePageUrl;
    [ObservableProperty] private bool    _hasStoreUrl;
    [ObservableProperty] private string  _storeButtonLabel = "🛒  View in Store";

    // ── Trailer ───────────────────────────────────────────────────────────────
    /// <summary>YouTube trailer URL from the real Games.Database (e.g. https://youtu.be/…).</summary>
    [ObservableProperty] private string? _trailerUrl;
    [ObservableProperty] private bool    _hasTrailer;
    [ObservableProperty] private string  _trailerLabel = "▶  Watch Trailer";
    [ObservableProperty] private string? _exophaseUrl;
    [ObservableProperty] private bool    _hasExophaseUrl;
    [ObservableProperty] private bool    _isExophaseSyncing;
    [ObservableProperty] private string  _exophaseSyncStatus = "";

    // ── Ludusavi save-sync ────────────────────────────────────────────────────
    /// <summary>True while a Ludusavi save backup is in progress.</summary>
    [ObservableProperty] private bool   _isLudusaviSyncing;
    /// <summary>Human-readable status of the last (or current) Ludusavi sync operation.</summary>
    [ObservableProperty] private string _ludusaviSyncStatus = "";
    /// <summary>True while a Ludusavi save restore is in progress.</summary>
    [ObservableProperty] private bool   _isLudusaviRestoring;

    /// <summary>
    /// True when the in-app trailer player overlay is visible.
    /// Bound to the WebView overlay in GameDetailView.axaml.
    /// </summary>
    [ObservableProperty] private bool    _isTrailerPlayerOpen;

    // ── VLC local file player ─────────────────────────────────────────────────
    /// <summary>True when the in-app VLC file-player overlay is visible.</summary>
    [ObservableProperty] private bool    _isVlcPlayerOpen;
    /// <summary>Path (or network URI) of the media currently loaded in the VLC player.</summary>
    [ObservableProperty] private string  _vlcMediaPath = "";
    /// <summary>
    /// Delegate set by the View code-behind.  When invoked, the View shows a file
    /// picker and—once the user selects a file—starts VLC playback in the overlay.
    /// </summary>
    public System.Action? PlayLocalVideoRequested { get; set; }

    /// <summary>
    /// The extracted YouTube video ID (e.g. "dQw4w9WgXcQ").
    /// Empty string when <see cref="TrailerUrl"/> is not a recognised YouTube URL.
    /// </summary>
    public string YoutubeVideoId => ExtractYoutubeVideoId(TrailerUrl);

    /// <summary>
    /// Returns <see langword="true"/> when <see cref="TrailerUrl"/> is a valid
    /// http/https URL that can be loaded directly in the WebView
    /// (covers YouTube embeds and any other web-hosted trailer, e.g. Triller).
    /// </summary>
    public bool TrailerIsWebUrl =>
        !string.IsNullOrEmpty(TrailerUrl) &&
        Uri.TryCreate(TrailerUrl, UriKind.Absolute, out var u) &&
        (u.Scheme == Uri.UriSchemeHttp || u.Scheme == Uri.UriSchemeHttps);

    /// <summary>
    /// The URL loaded by the in-app WebView player.
    /// <list type="bullet">
    ///   <item>YouTube: uses the embed format so autoplay works.</item>
    ///   <item>Any other http/https URL (e.g. Triller): loaded directly.</item>
    ///   <item>When the overlay is closed returns <c>"about:blank"</c> so the
    ///         WebView stops playback and the binding re-fires on next open.</item>
    /// </list>
    /// </summary>
    public string TrailerEmbedUrl
    {
        get
        {
            if (!IsTrailerPlayerOpen || string.IsNullOrEmpty(TrailerUrl)) return "about:blank";
            var videoId = YoutubeVideoId;
            if (!string.IsNullOrEmpty(videoId))
                return $"https://www.youtube.com/embed/{videoId}?autoplay=1&rel=0";
            // Non-YouTube web URL: load directly in the WebView
            if (TrailerIsWebUrl) return TrailerUrl!;
            return "about:blank";
        }
    }

    partial void OnTrailerUrlChanged(string? value)
    {
        OnPropertyChanged(nameof(YoutubeVideoId));
        OnPropertyChanged(nameof(TrailerIsWebUrl));
        OnPropertyChanged(nameof(TrailerEmbedUrl));
    }

    partial void OnIsTrailerPlayerOpenChanged(bool value)
    {
        // Always notify so the WebView URL binding fires in both directions:
        // open  → "about:blank" → URL  (WebView navigates to video)
        // close → URL → "about:blank"  (WebView stops playback/audio)
        OnPropertyChanged(nameof(YoutubeVideoId));
        OnPropertyChanged(nameof(TrailerIsWebUrl));
        OnPropertyChanged(nameof(TrailerEmbedUrl));
    }

    partial void OnExophaseUrlChanged(string? value)
    {
        HasExophaseUrl    = !string.IsNullOrWhiteSpace(value);
        ExophaseSyncStatus = "";
        IsExophaseSyncing  = false;
    }

    /// <summary>
    /// Extracts the YouTube video ID from <c>youtube.com/watch?v=</c>, <c>youtu.be/</c>,
    /// or <c>youtube.com/shorts/</c> URLs.  Returns an empty string for other URLs.
    /// </summary>
    private static string ExtractYoutubeVideoId(string? url)
    {
        if (string.IsNullOrEmpty(url)) return "";
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)) return "";
        var host = uri.Host.ToLowerInvariant();

        if (host == "youtu.be" || host == "www.youtu.be")
            return uri.AbsolutePath.TrimStart('/').Split('?')[0];

        if (host == "youtube.com" || host == "www.youtube.com")
        {
            // /watch?v=ID — parse query string manually (avoids System.Web dependency)
            var query = uri.Query.TrimStart('?');
            foreach (var part in query.Split('&'))
            {
                var eq = part.IndexOf('=');
                if (eq < 0) continue;
                var paramName  = Uri.UnescapeDataString(part[..eq]);
                var paramValue = Uri.UnescapeDataString(part[(eq + 1)..]);
                if (paramName == "v" && !string.IsNullOrEmpty(paramValue))
                    return paramValue;
            }

            // /shorts/ID  or  /embed/ID
            var segs = uri.AbsolutePath.TrimStart('/').Split('/');
            if (segs.Length >= 2 && (segs[0] == "shorts" || segs[0] == "embed"))
                return segs[1].Split('?')[0];
        }

        return "";
    }

    // ── Screenshots ───────────────────────────────────────────────────────────
    public ObservableCollection<string> Screenshots { get; } = new();
    [ObservableProperty] private bool _hasScreenshots;

    // ── Achievements ──────────────────────────────────────────────────────────
    public ObservableCollection<Achievement> Achievements { get; } = new();
    /// <summary>Subset of Achievements currently visible (respects ShowAllAchievements flag).</summary>
    public ObservableCollection<Achievement> VisibleAchievements { get; } = new();
    [ObservableProperty] private bool   _hasAchievements;
    [ObservableProperty] private string _achievementsLabel = "";
    /// <summary>When false, only the first <see cref="AchievementsPreviewCount"/> achievements are shown.</summary>
    [ObservableProperty] private bool   _showAllAchievements = false;
    [ObservableProperty] private bool   _hasMoreAchievements = false;
    private const int AchievementsPreviewCount = 6;

    /// <summary>First five achievements (unlocked first) shown on the Wii / Switch game card shelf.</summary>
    public ObservableCollection<Achievement> CardAchievements { get; } = new();
    [ObservableProperty] private int    _achievementPercent;
    [ObservableProperty] private string _achievementProgressText = "";

    partial void OnShowAllAchievementsChanged(bool value) => RefreshVisibleAchievements();

    [RelayCommand]
    private void ToggleShowAllAchievements()
        => ShowAllAchievements = !ShowAllAchievements;

    // ── Local game / drive info ───────────────────────────────────────────────
    [ObservableProperty] private bool   _isLocalGame;
    [ObservableProperty] private bool   _hasMultipleDrives;
    [ObservableProperty] private int    _selectedDriveIndex;
    [ObservableProperty] private string _activeDriveLabel = "";
    [ObservableProperty] private string _activeDrivePath  = "";
    [ObservableProperty] private string _activeExeType    = "";

    /// <summary>
    /// Database description stored when <see cref="EnrichFromDatabaseGame"/> is called.
    /// Prevents <see cref="RefreshActiveDrive"/> from overwriting a real description
    /// with the "Installed at: …" placeholder.
    /// </summary>
    private string? _databaseDescription;

    /// <summary>
    /// TitleID from the Games Database, stored when <see cref="EnrichFromDatabaseGame"/>
    /// is called.  Used as a fallback by <see cref="LoadSwitchMods"/> and
    /// <see cref="OpenSwitchModsFolder"/> when the scanned ROM does not carry a TitleID.
    /// </summary>
    private string? _databaseTitleId;
    public string? CurrentTitleId => _currentLocalRom?.TitleId ?? _databaseTitleId;

    // ── Install / launch state ────────────────────────────────────────────────
    /// <summary>True when the game is found installed on a local drive.</summary>
    [NotifyPropertyChangedFor(nameof(ShowStandaloneSteamInstall))]
    [NotifyPropertyChangedFor(nameof(ShowExclusiveInstall))]
    [NotifyPropertyChangedFor(nameof(ShowRepackInstall))]
    [ObservableProperty] private bool _isInstalled;
    /// <summary>True when a repack archive is available to install (but game is not yet installed).</summary>
    [NotifyPropertyChangedFor(nameof(ShowStandaloneSteamInstall))]
    [NotifyPropertyChangedFor(nameof(ShowRepackInstall))]
    [ObservableProperty] private bool _isRepack;
    /// <summary>
    /// True when this entry is a cloud library game that is not installed locally
    /// (no matching local game, ROM, repack, or Steam installable link).
    /// Shows a placeholder "Install" button in the UI.
    /// </summary>
    [ObservableProperty] private bool _isCloudOnly;
    /// <summary>File path of the repack archive/folder/setup, used by the Install command.</summary>
    [ObservableProperty] private string _repackPath = "";
    /// <summary>Display label for the repack archive size.</summary>
    [ObservableProperty] private string _repackSizeLabel = "";
    /// <summary>True when the repack is a folder with a setup installer (Setup.exe).</summary>
    [ObservableProperty] private bool _isSetupRepack;
    /// <summary>True when the repack is an archive and we should show a drive-selection picker.</summary>
    [ObservableProperty] private bool _showDrivePicker;
    /// <summary>True when both repack and Steam install sources are available and the user must choose one.</summary>
    [ObservableProperty] private bool _showInstallSourcePicker;
    /// <summary>Extraction progress percentage (0–100) shown in the progress bar during archive extraction.</summary>
    [ObservableProperty] private double _extractionProgress;
    /// <summary>True while an archive is being extracted — drives the progress bar visibility.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(InstallButtonLabel))]
    private bool _isExtracting;
    /// <summary>Label for the Install button: "Install" normally, "Installing…" during extraction.</summary>
    public string InstallButtonLabel => IsExtracting ? "Installing…" : "Install";
    /// <summary>Status message shown in the main info panel during/after archive installation (not the settings panel).</summary>
    [ObservableProperty] private string _installStatusMessage = "";
    /// <summary>True when <see cref="InstallStatusMessage"/> represents an error (drives red foreground in the UI).</summary>
    [ObservableProperty] private bool _installStatusIsError;
    /// <summary>Foreground colour for <see cref="InstallStatusMessage"/>: red on error, green on success.</summary>
    public string InstallStatusForeground => InstallStatusIsError ? "#f85149" : "#3fb950";

    partial void OnInstallStatusIsErrorChanged(bool value) => OnPropertyChanged(nameof(InstallStatusForeground));

    // ── Running-game state (Play → Playing... → Resume) ───────────────────────
    /// <summary>True while the launched game process is still running.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(PlayButtonLabel))]
    [NotifyPropertyChangedFor(nameof(PlayButtonIsResume))]
    private bool _isGameRunning;

    /// <summary>Identity of the game that was launched; this VM is reused for whichever game page is open, so Title/Platform can differ.</summary>
    public string RunningTitle { get; private set; } = "";
    public string RunningPlatform { get; private set; } = "";

    partial void OnIsGameRunningChanged(bool value)
    {
        Services.NavSoundService.GameHasInput = value;
        if (value) { RunningTitle = Title; RunningPlatform = Platform; }
        else { RunningTitle = ""; RunningPlatform = ""; }
    }

    /// <summary>
    /// Label shown on the main play button text block (the arrow icon is separate in XAML).
    /// "Play" normally, "Playing..." while the process is active.
    /// The "Resume" state is indicated by <see cref="PlayButtonIsResume"/> instead.
    /// </summary>
    public string PlayButtonLabel =>
        IsGameRunning ? "Playing..." : "Play";

    /// <summary>
    /// True once the game has been launched from this detail view and the process
    /// has exited — the button switches to a blue "Resume" style so the user can
    /// bring the game window back to the foreground.
    /// </summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(PlayButtonLabel))]
    private bool _playButtonIsResume;

    /// <summary>
    /// The running game process stored so we can bring it to the foreground when
    /// the user clicks the Resume button.  Null when not tracked.
    /// </summary>
    private System.Diagnostics.Process? _runningProcess;

    /// <summary>
    /// Called by MainViewModel after a tracked game session ends so the button
    /// can switch from "Playing..." to "Resume" (or back to "Play" if the detail
    /// view was closed and re-opened).
    /// </summary>
    public void OnGameSessionEnded(string platform, string title)
    {
        if (!string.Equals(platform, Platform, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(title, Title, StringComparison.OrdinalIgnoreCase))
            return;

        IsGameRunning    = false;
        PlayButtonIsResume = false; // game exited — no window to resume
        _runningProcess  = null;
    }

    /// <summary>
    /// Kills the currently running game process immediately (called from Quick Menu "Exit Game").
    /// Has no effect when no process is being tracked.
    /// </summary>
    public void ForceExitGame()
    {
        try
        {
            if (_runningProcess != null && !_runningProcess.HasExited)
                _runningProcess.Kill(entireProcessTree: true);
        }
        catch { /* best-effort */ }
    }

    // ── Repack-available badge (shown alongside an installed game) ────────────
    /// <summary>True when the game is installed AND a matching repack archive is also available.</summary>
    [ObservableProperty] private bool _hasMatchingRepack;
    /// <summary>Human-readable label for the matching repack (e.g. "🗜 Repack available · 12.4 GB").</summary>
    [ObservableProperty] private string _matchingRepackLabel = "";

    /// <summary>Available drives for archive-repack installation.</summary>
    public ObservableCollection<InstallDriveOption> InstallDrives { get; } = new();

    // ── Static compiled regex ─────────────────────────────────────────────────
    /// <summary>Switch TitleID pattern: exactly 16 hexadecimal characters (e.g. "0100152000022000").</summary>
    private static readonly Regex _switchTitleIdValidationRegex =
        new(@"^[0-9A-Fa-f]{16}$", RegexOptions.Compiled);
    private static readonly Regex _achievementLookupPrefixRegex =
        new(@"^(achievement|ach|stat)[\s_.:-]*", RegexOptions.Compiled);
    private static readonly Regex _achievementLookupNonAlnumRegex =
        new(@"[^a-z0-9]+", RegexOptions.Compiled);

    public ObservableCollection<string> DriveLabels { get; } = new();

    private List<LocalGameDriveEntry> _driveInstances = new();

    /// <summary>Steam AppId for locally-installed Steam games (0 for non-Steam games).</summary>
    private int _steamAppId;

    // ── Controller profile ────────────────────────────────────────────────────
    /// <summary>
    /// The controller profile that is currently active for this game.
    /// Read by <see cref="MainWindow"/> every tick to feed the
    /// <see cref="Services.ControllerInputInjector"/>.
    /// </summary>
    public Models.ControllerProfile? ActiveControllerProfile { get; private set; }

    /// <summary>
    /// Display name of the active controller profile ("Default" when none is set).
    /// </summary>
    [ObservableProperty] private string _activeControllerProfileName = "Default";

    /// <summary>Loads the named controller profile for this game from disk.</summary>
    public void SetActiveControllerProfile(Models.ControllerProfile? profile)
    {
        ActiveControllerProfile = profile;
        ActiveControllerProfileName = profile?.ProfileName ?? "Default";
        ControllerDiagram.Load(profile);
    }

    /// <summary>Steam-style diagram of the active controller profile, shown in the controller panel.</summary>
    public ControllerDiagramVm ControllerDiagram { get; } = new();

    // ── Title / App ID display ────────────────────────────────────────────────
    /// <summary>
    /// Human-readable identifier shown in the game-info panel.
    /// For Steam games shows the AppId (e.g. "AppId: 1091500");
    /// for ROM/emulated games shows the platform TitleId (e.g. "TitleId: 454108E6").
    /// Empty when neither value is available.
    /// </summary>
    [ObservableProperty] private string _displayTitleId = "";
    /// <summary>True when <see cref="DisplayTitleId"/> has a non-empty value to show.</summary>
    [ObservableProperty] private bool   _hasDisplayTitleId;

    /// <summary>
    /// True when the game is a Steam-API-registered title that is not currently
    /// installed locally.  Shows an "Install via Steam" button in the UI.
    /// </summary>
    [NotifyPropertyChangedFor(nameof(ShowStandaloneSteamInstall))]
    [ObservableProperty] private bool   _isSteamInstallable;
    /// <summary>steam://install/{AppId} URL for the Install via Steam button.</summary>
    [ObservableProperty] private string _steamInstallUrl = "";
    /// <summary>
    /// True when a Steam AppId is known for this game, making a "▶ Launch via Steam"
    /// entry available alongside other exe options in the settings panel.
    /// </summary>
    [ObservableProperty] private bool   _hasSteamLaunchOption;
    public bool HasEpicLaunchOption => IsInstalled && EpicLaunchUrl() != null;
    public bool ShowStandaloneSteamInstall => (IsSteamInstallable || HasEpicInstall) && !IsRepack && !ShowExclusiveInstall;
    /// <summary>Game OS exclusives (Digital Abyss, Snake Plus) use the repack-style Install button (drive picker, installs to &lt;root&gt;/Games).</summary>
    public bool ShowExclusiveInstall => _exclusive != null && !IsInstalled;
    public bool ShowRepackInstall => IsRepack || ShowExclusiveInstall;

    /// <summary>Epic Games library owns this title (Epic can install it).</summary>
    [NotifyPropertyChangedFor(nameof(ShowStandaloneSteamInstall))]
    [ObservableProperty] private bool   _hasEpicInstall;
    [ObservableProperty] private string _epicInstallUrl = "";
    /// <summary>User-added download link for this game, saved per account.</summary>
    [ObservableProperty] private string _downloadUrl = "";

    private bool _skipSourcePicker;
    private int InstallSourceCount => (IsRepack ? 1 : 0) + (IsSteamInstallable ? 1 : 0) + (HasEpicInstall ? 1 : 0)
                                      + (string.IsNullOrWhiteSpace(DownloadUrl) ? 0 : 1);

    /// <summary>Resolves Epic ownership and the saved download link for the current title.</summary>
    private void ResolveStoreInstallSources(string title)
    {
        var owned = OwnedStoreGamesService.FindOwned(_currentUsername, title);
        var epic = owned.FirstOrDefault(o => o.Store == "Epic Games");
        HasEpicInstall = epic != null && !IsInstalled;
        EpicInstallUrl = epic == null ? "" :
            !string.IsNullOrEmpty(epic.LaunchId) ? $"com.epicgames.launcher://apps/{Uri.EscapeDataString(epic.LaunchId)}?action=install"
            : $"https://store.epicgames.com/en-US/browse?q={Uri.EscapeDataString(title)}";
        DownloadUrl = OwnedStoreGamesService.GetDownloadUrl(_currentUsername, title) ?? "";
        if (HasEpicInstall) IsCloudOnly = false;
    }

    private Services.ExclusiveGame? _exclusive;

    /// <summary>Marks a Game OS exclusive as installed (ready to play) when its desktop app is already on disk.</summary>
    private void ApplyExclusiveState(string? platform, string? title)
    {
        _exclusive = Services.ExclusiveGameInstallerService.Find(platform, title);
        if (_exclusive != null && !IsInstalled) IsCloudOnly = false;
        OnPropertyChanged(nameof(ShowStandaloneSteamInstall));
        OnPropertyChanged(nameof(ShowExclusiveInstall));
        OnPropertyChanged(nameof(ShowRepackInstall));
        var found = _exclusive != null && !IsInstalled ? Services.ExclusiveGameInstallerService.FindInstalledExe(_exclusive) : null;
        if (found == null) return;
        SetExclusiveInstalled(found);
    }

    private void SetExclusiveInstalled(string exe)
    {
        IsInstalled = true;
        IsRepack = false;
        IsCloudOnly = false;
        _driveInstances = new List<LocalGameDriveEntry>
        {
            new() { DriveRoot = Path.GetPathRoot(exe) ?? "", FolderPath = Path.GetDirectoryName(exe) ?? "", ExecutablePath = exe, ExecutableType = "exe" }
        };
        DriveLabels.Clear();
        DriveLabels.Add(_driveInstances[0].DriveRoot);
        HasMultipleDrives = false;
        SelectedDriveIndex = 0;
        RefreshActiveDrive();
        OnPropertyChanged(nameof(ShowStandaloneSteamInstall));
        OnPropertyChanged(nameof(ShowExclusiveInstall));
        OnPropertyChanged(nameof(ShowRepackInstall));
    }

    private async System.Threading.Tasks.Task InstallExclusiveAsync(string installFolder)
    {
        if (IsExtracting) return;
        ShowInstallSourcePicker = false;
        InstallStatusMessage = $"⏳  Downloading and installing {_exclusive?.Title}…";
        InstallStatusIsError = false;
        ExtractionProgress = 0;
        IsExtracting = true;
        try
        {
            var progress = new Progress<double>(p => ExtractionProgress = p);
            var exe = await Services.ExclusiveGameInstallerService.InstallAsync(_exclusive!, installFolder, progress);
            WriteGameOsTitle(installFolder, Title);
            SetExclusiveInstalled(exe);
            InstallStatusMessage = $"✓  {_exclusive!.Title} is installed and ready to play.";
        }
        catch (Exception ex)
        {
            Services.DevLogService.Log($"[ExclusiveGame] install failed: {ex}");
            InstallStatusMessage = $"⛔  Install failed: {ex.Message}";
            InstallStatusIsError = true;
        }
        finally { IsExtracting = false; }
    }

    /// <summary>Single Install entry point: one source launches directly, several (or none yet) ask the user.</summary>
    [RelayCommand]
    private void InstallGame()
    {
        if (ShowExclusiveInstall) { InstallRepack(); return; }
        if (InstallSourceCount == 1)
        {
            if (HasEpicInstall) { InstallViaEpic(); return; }
            if (IsSteamInstallable) { InstallViaSteam(); return; }
            if (IsRepack) { _skipSourcePicker = true; try { InstallRepack(); } finally { _skipSourcePicker = false; } return; }
            OpenDownloadUrl(); return;
        }
        ShowInstallSourcePicker = true;
    }

    [RelayCommand]
    private void InstallViaEpic()
    {
        if (string.IsNullOrEmpty(EpicInstallUrl)) return;
        ShowInstallSourcePicker = false;
        try { System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo { FileName = EpicInstallUrl, UseShellExecute = true }); }
        catch { /* best-effort */ }
    }

    [RelayCommand]
    private void ChooseEpicInstallSource() => InstallViaEpic();

    /// <summary>Saves the typed download link for this game and opens it.</summary>
    [RelayCommand]
    private void ChooseUrlInstallSource()
    {
        var url = (DownloadUrl ?? "").Trim();
        if (!Uri.TryCreate(url, UriKind.Absolute, out var u) || (u.Scheme != "http" && u.Scheme != "https")) return;
        OwnedStoreGamesService.SetDownloadUrl(_currentUsername, Title, url);
        DownloadUrl = url;
        OpenDownloadUrl();
    }

    private void OpenDownloadUrl()
    {
        ShowInstallSourcePicker = false;
        try { System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo { FileName = DownloadUrl, UseShellExecute = true }); }
        catch { /* best-effort */ }
    }

    /// <summary>Cached reference to the current LocalRom (if any), used to expose AdditionalPaths in settings.</summary>
    private LocalRom? _currentLocalRom;

    // ── Nintendo Switch / Ryujinx mod management ──────────────────────────────
    /// <summary>True when the current game is a Nintendo Switch title.</summary>
    [ObservableProperty] private bool _isSwitch;
    /// <summary>True when at least one Ryujinx mod is found for this game's TitleID.</summary>
    [ObservableProperty] private bool _hasSwitchMods;
    /// <summary>Controls visibility of the mods management panel (toggled by the Mods button).</summary>
    [ObservableProperty] private bool _showModsPanel;
    /// <summary>Status message shown at the bottom of the mods section (save confirmation / error).</summary>
    [ObservableProperty] private string _switchModsStatus = "";
    /// <summary>True when mods.json was found but contained no entries (vs. the file not existing at all).</summary>
    [ObservableProperty] private bool _modsJsonExistsButEmpty;
    /// <summary>True when no mods are loaded AND the mods.json file was not found (shows "no file" empty state).</summary>
    public bool ShowModsNotFoundMessage => !HasSwitchMods && !ModsJsonExistsButEmpty;

    partial void OnHasSwitchModsChanged(bool value)    => OnPropertyChanged(nameof(ShowModsNotFoundMessage));
    partial void OnModsJsonExistsButEmptyChanged(bool value) => OnPropertyChanged(nameof(ShowModsNotFoundMessage));

    /// <summary>Full path to the mods.json currently loaded (null when mods are not available).</summary>
    private string? _ryujinxModsJsonPath;
    /// <summary>All Ryujinx mods for the current game, populated by <see cref="LoadSwitchMods"/>.</summary>
    public ObservableCollection<RyujinxModVm> SwitchMods { get; } = new();

    /// <summary>Full path to the mods.json for the current Switch game, shown in the mods panel.</summary>
    [ObservableProperty] private string _switchModsJsonPath = "";

    // ── Per-game reviews ──────────────────────────────────────────────────────
    public System.Collections.ObjectModel.ObservableCollection<Models.GameReview> Reviews { get; } = new();
    [ObservableProperty] private bool   _hasReviews;
    [ObservableProperty] private bool   _showReviewPanel;
    [ObservableProperty] private int    _newReviewRating = 5; // 1–5 stars
    [ObservableProperty] private string _newReviewNote   = "";
    [ObservableProperty] private string _reviewStatus    = "";

    [RelayCommand]
    private void ToggleReviewPanel() => ShowReviewPanel = !ShowReviewPanel;

    [RelayCommand]
    private void SubmitReview()
    {
        if (string.IsNullOrEmpty(_currentUsername)) return;
        if (NewReviewRating < 1 || NewReviewRating > 5) return;

        var review = new Models.GameReview
        {
            Username  = _currentUsername,
            Rating    = NewReviewRating,
            Note      = NewReviewNote.Trim(),
            CreatedAt = System.DateTime.UtcNow.ToString("o"),
        };

        Services.GameReviewService.AddOrUpdateReview(Platform, Title, review);

        // Upload to Games.Database in the background (fire-and-forget)
        string? titleId = _currentLocalRom?.TitleId ?? _databaseTitleId;
        string  title   = Title;
        string  platform = Platform;
        _ = System.Threading.Tasks.Task.Run(async () =>
        {
            try
            {
                using var svc = new Services.GitHubDataService();
                await svc.UploadReviewToDatabaseAsync(platform, titleId, title, review);
            }
            catch (Exception ex)
            {
                Services.DevLogService.Log($"[Review] Upload failed: {ex.Message}");
            }
        });

        // Refresh the displayed list
        LoadReviews();
        LoadControllerProfiles();

        NewReviewNote  = "";
        ReviewStatus   = "✓ Review saved!";
    }

    /// <summary>
    /// The current user's username, set by <see cref="MainViewModel"/> after login
    /// so the review panel knows which user is submitting.
    /// </summary>
    private string _currentUsername = "";

    /// <summary>Wired by MainViewModel after login to attach the logged-in username.</summary>
    public void SetCurrentUser(string username) { _currentUsername = username; RefreshCompatVotes(); }

    private void LoadReviews()
    {
        Reviews.Clear();
        var all = Services.GameReviewService.LoadReviews(Platform, Title);
        foreach (var r in all)
            Reviews.Add(r);
        HasReviews = Reviews.Count > 0;
        AverageRatingLabel = HasReviews
            ? $"{Reviews.Average(r => r.Rating):0.0} / 5  ({Reviews.Count})"
            : "No ratings yet";
        _localRatingSum   = Reviews.Sum(r => r.Rating);
        _localRatingCount = Reviews.Count;
        RefreshRatingLabels();
        LoadRemoteRatingStat();

        CompatibilityReports.Clear();
        foreach (var c in Services.GameReviewService.LoadCompatibility(Platform, Title))
            CompatibilityReports.Add(c);
        HasCompatibilityReports = CompatibilityReports.Count > 0;
        RefreshCompatVotes();
    }

    [ObservableProperty] private string _averageRatingLabel = "No ratings yet";

    // ── Ratings block (same lines as the website's game info: Game OS users + IGDB) ──
    [ObservableProperty] private string _gameOsRatingLabel = "Game OS users: No ratings yet";
    [ObservableProperty] private string _igdbRatingLabel   = "IGDB: No ratings yet";
    private double _igdbRating;
    private double _localRatingSum;
    private int    _localRatingCount;
    private (double Sum, int Count)? _remoteRatingStat;
    private string _remoteRatingKey = "";

    private static string StarsText(double v) { int r = (int)Math.Round(v); return new string('★', r) + new string('☆', 5 - r); }

    private void RefreshRatingLabels()
    {
        // The shared stats already include the user's own uploaded review, so prefer them over local data
        double sum = _remoteRatingStat is { Count: > 0 } ? _remoteRatingStat.Value.Sum : _localRatingSum;
        int    cnt = _remoteRatingStat is { Count: > 0 } ? _remoteRatingStat.Value.Count : _localRatingCount;
        GameOsRatingLabel = cnt > 0
            ? $"Game OS users: {StarsText(sum / cnt)} {sum / cnt:0.0} ({cnt} review{(cnt == 1 ? "" : "s")})"
            : "Game OS users: No ratings yet";
        IgdbRatingLabel = _igdbRating > 0 ? $"IGDB: {StarsText(_igdbRating)} {_igdbRating:0.0}" : "IGDB: No ratings yet";
    }

    private void LoadRemoteRatingStat()
    {
        if (string.IsNullOrWhiteSpace(Title)) return;
        string platform = Platform, title = Title, key = platform + "|" + title;
        if (key == _remoteRatingKey) return;
        _remoteRatingKey = key;
        _remoteRatingStat = null;
        _ = System.Threading.Tasks.Task.Run(async () =>
        {
            try
            {
                using var svc = new Services.GitHubDataService();
                var stat = await svc.GetGameRatingStatAsync(platform, title);
                Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                {
                    if (_remoteRatingKey != key) return;
                    _remoteRatingStat = stat;
                    RefreshRatingLabels();
                });
            }
            catch (Exception ex) { Services.DevLogService.Log($"[Ratings] Remote stats failed: {ex.Message}"); }
        });
    }

    // ── Per-game compatibility reports ────────────────────────────────────────
    public System.Collections.ObjectModel.ObservableCollection<Models.GameCompatibility> CompatibilityReports { get; } = new();
    [ObservableProperty] private bool   _hasCompatibilityReports;
    [ObservableProperty] private bool   _showCompatibilityPanel;

    // ── Community compatibility votes (same model as the website) ─────────────
    private const double CompatBarWidth = 420;
    [ObservableProperty] private int    _compatGreen;
    [ObservableProperty] private int    _compatAmber;
    [ObservableProperty] private int    _compatRed;
    [ObservableProperty] private string _compatSummary = "No votes yet";
    [ObservableProperty] private string _compatVoteStatus = "";
    [ObservableProperty] private bool   _canVoteCompat;
    [ObservableProperty] private bool   _showCompatVotes;
    [ObservableProperty] private double _compatGreenWidth;
    [ObservableProperty] private double _compatAmberWidth;
    [ObservableProperty] private double _compatRedWidth;

    private static bool IsPcPlatformName(string p) =>
        string.IsNullOrWhiteSpace(p) || p.Equals("PC", StringComparison.OrdinalIgnoreCase) ||
        p.Equals("Windows", StringComparison.OrdinalIgnoreCase) || p.Equals("Steam", StringComparison.OrdinalIgnoreCase);

    private Dictionary<string, string> _remoteCompatVotes = new(StringComparer.OrdinalIgnoreCase);
    private string _remoteCompatKey = "";

    /// <summary>Fetches the community votes the website shows (compatibility/&lt;platform&gt;/&lt;title&gt;.json).</summary>
    private void LoadRemoteCompatVotes()
    {
        if (IsPcPlatformName(Platform) || string.IsNullOrWhiteSpace(Title))
        {
            _remoteCompatKey = "";
            _remoteCompatVotes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            return;
        }
        FlushPendingCompatVotes();
        string key = Platform + "|" + Title;
        if (key == _remoteCompatKey) return;
        _remoteCompatKey = key;
        // This VM is reused across games: never carry the previous game's votes over.
        _remoteCompatVotes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        string platform = Platform, title = Title;
        _ = System.Threading.Tasks.Task.Run(async () =>
        {
            try
            {
                using var svc = new Services.GitHubDataService();
                var votes = await svc.GetGameCompatVotesAsync(platform, title);
                if (votes == null) return;
                Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                {
                    if (_remoteCompatKey != key) return;
                    _remoteCompatVotes = votes;
                    RefreshCompatVotes();
                });
            }
            catch (Exception ex) { Services.DevLogService.Log($"[Compat] Remote votes failed: {ex.Message}"); }
        });
    }

    private void RefreshCompatVotes()
    {
        ShowCompatVotes = !IsPcPlatformName(Platform);
        LoadRemoteCompatVotes();
        var votes = new Dictionary<string, string>(_remoteCompatVotes, StringComparer.OrdinalIgnoreCase);
        foreach (var kv in Services.GameReviewService.LoadCompatVotes(Platform, Title)) votes[kv.Key] = kv.Value;
        CompatGreen = votes.Values.Count(v => v == "green");
        CompatAmber = votes.Values.Count(v => v == "amber");
        CompatRed   = votes.Values.Count(v => v == "red");
        int total = CompatGreen + CompatAmber + CompatRed;
        CompatGreenWidth = total == 0 ? 0 : CompatBarWidth * CompatGreen / total;
        CompatAmberWidth = total == 0 ? 0 : CompatBarWidth * CompatAmber / total;
        CompatRedWidth   = total == 0 ? 0 : CompatBarWidth * CompatRed / total;

        string verdict = "";
        int best = Math.Max(CompatGreen, Math.Max(CompatAmber, CompatRed));
        if (total > 0)
            verdict = (best == CompatGreen ? "🟢 Playable" : best == CompatAmber ? "🟠 In Game" : "🔴 No Boot") + " – ";
        CompatSummary = $"{verdict}{total} vote{(total == 1 ? "" : "s")}";

        bool voted = !string.IsNullOrEmpty(_currentUsername) && votes.TryGetValue(_currentUsername, out var mine);
        if (voted)
        {
            votes.TryGetValue(_currentUsername, out var r);
            CompatVoteStatus = "You voted: " + (r == "green" ? "Playable" : r == "amber" ? "In Game" : "No Boot");
        }
        else CompatVoteStatus = string.IsNullOrEmpty(_currentUsername) ? "Log in to vote." : "";
        CanVoteCompat = ShowCompatVotes && !voted && !string.IsNullOrEmpty(_currentUsername);
    }

    [RelayCommand]
    private void VoteCompat(string? rating)
    {
        if (rating is not ("green" or "amber" or "red") || string.IsNullOrEmpty(_currentUsername)) return;
        if (!Services.GameReviewService.AddCompatVote(Platform, Title, _currentUsername, rating))
            CompatVoteStatus = "You have already voted.";
        else
        {
            string platform = Platform, title = Title, user = _currentUsername;
            string? titleId = _currentLocalRom?.TitleId ?? _databaseTitleId;
            Services.GameReviewService.AddPendingCompatVote(new Services.GameReviewService.PendingCompatVote(user, platform, title, rating, titleId));
            FlushPendingCompatVotes();
        }
        RefreshCompatVotes();
    }

    private int _flushingCompat;

    /// <summary>Uploads queued votes to the repo's compat-queue; failed ones stay on disk and retry next time.</summary>
    private void FlushPendingCompatVotes()
    {
        if (System.Threading.Interlocked.Exchange(ref _flushingCompat, 1) == 1) return;
        _ = System.Threading.Tasks.Task.Run(async () =>
        {
            try
            {
                foreach (var v in Services.GameReviewService.LoadPendingCompatVotes())
                {
                    try
                    {
                        using var svc = new Services.GitHubDataService();
                        await svc.QueueGameCompatVoteAsync(v.Username, v.Platform, v.Title, v.Rating, v.TitleId);
                        Services.GameReviewService.RemovePendingCompatVote(v);
                    }
                    catch (Exception ex) { Services.DevLogService.Log($"[Compat] Vote upload failed (will retry): {ex.Message}"); }
                }
            }
            finally { System.Threading.Interlocked.Exchange(ref _flushingCompat, 0); }
        });
    }

    [RelayCommand]
    private void SetReviewRating(string? stars)
    {
        if (int.TryParse(stars, out var n) && n is >= 1 and <= 5) NewReviewRating = n;
    }

    public string ReviewStarsPreview => new string('★', NewReviewRating) + new string('☆', 5 - NewReviewRating);
    partial void OnNewReviewRatingChanged(int value) => OnPropertyChanged(nameof(ReviewStarsPreview));

    [RelayCommand]
    private void ToggleCompatibilityPanel() => ShowCompatibilityPanel = !ShowCompatibilityPanel;

    // ── Per-game controller profiles ──────────────────────────────────────────
    public System.Collections.ObjectModel.ObservableCollection<Models.ControllerProfile> ControllerProfiles { get; } = new();
    [ObservableProperty] private bool   _hasControllerProfiles;
    [ObservableProperty] private bool   _showControllerPanel;
    [ObservableProperty] private bool   _showNewProfileForm;
    [ObservableProperty] private bool   _isControllerSyncing;
    [ObservableProperty] private string _newProfileName        = "";
    [ObservableProperty] private string _newProfileDescription = "";
    [ObservableProperty] private string _controllerStatus      = "";

    [RelayCommand]
    private void ToggleControllerPanel()
    {
        ShowControllerPanel = !ShowControllerPanel;
        if (ShowControllerPanel) { LoadControllerProfiles(); ScanSteamConfigs(); }
    }

    // ── Steam controller configs → profiles for this game ───────────────────
    public System.Collections.ObjectModel.ObservableCollection<SteamConfigVm> SteamConfigs { get; } = new();
    [ObservableProperty] private string _steamConfigUrl = "";

    [RelayCommand]
    private void ScanSteamConfigs()
    {
        SteamConfigs.Clear();
        try
        {
            foreach (var c in Services.SteamControllerConfigService.FindLocalConfigs().OrderBy(c => c.Title))
                SteamConfigs.Add(new SteamConfigVm(c));
            ControllerStatus = SteamConfigs.Count == 0
                ? "No Steam controller configs found on this PC. Paste a direct .vdf link to download one."
                : $"Found {SteamConfigs.Count} Steam controller config(s).";
        }
        catch (Exception ex) { ControllerStatus = "Steam scan failed: " + ex.Message; }
    }

    [RelayCommand]
    private void ImportSteamConfig(SteamConfigVm? item)
    {
        if (item == null) return;
        try { SaveSteamProfile(Services.SteamControllerConfigService.ImportFile(item.Config.Path)); }
        catch (Exception ex) { ControllerStatus = "Import failed: " + ex.Message; }
    }

    [RelayCommand]
    private async System.Threading.Tasks.Task DownloadSteamConfig()
    {
        if (IsControllerSyncing) return;
        IsControllerSyncing = true;
        try { SaveSteamProfile(await Services.SteamControllerConfigService.DownloadAsync(SteamConfigUrl)); SteamConfigUrl = ""; }
        catch (Exception ex) { ControllerStatus = "Download failed: " + ex.Message; }
        finally { IsControllerSyncing = false; }
    }

    private void SaveSteamProfile(Models.ControllerProfile profile)
    {
        profile.Author = string.IsNullOrEmpty(profile.Author) ? _currentUsername : profile.Author;
        Services.ControllerProfileService.AddOrUpdateProfile(Platform, Title, profile);
        LoadControllerProfiles();
        SetActiveControllerProfile(profile);
        ControllerStatus = $"✓ Imported \"{profile.ProfileName}\" from Steam and made it active.";
    }

    /// <summary>
    /// Reloads the controller profiles list and ensures the panel is visible.
    /// Called by the view after the editor window saves a profile.
    /// </summary>
    public void RefreshControllerProfiles()
    {
        ShowControllerPanel = true;
        LoadControllerProfiles();
    }

    [RelayCommand]
    private void CancelCreateProfile()
    {
        ShowNewProfileForm    = false;
        NewProfileName        = "";
        NewProfileDescription = "";
        MappingRows.Clear();
    }

    [RelayCommand]
    private void CreateControllerProfile()
    {
        string profileName = (NewProfileName ?? "").Trim();
        if (string.IsNullOrWhiteSpace(profileName)) return;

        try
        {
            // Build mappings from the editor rows.
            var mappings = new Dictionary<string, ControllerButtonAction>();
            foreach (var row in MappingRows)
            {
                mappings[row.ButtonName] = new ControllerButtonAction
                {
                    Press   = string.IsNullOrWhiteSpace(row.PressAction) ? "Empty" : row.PressAction.Trim(),
                    Hold    = string.IsNullOrWhiteSpace(row.HoldAction)  ? "Empty" : row.HoldAction.Trim(),
                    Release = "Empty",
                    Double  = "Empty",
                };
            }

            var profile = new ControllerProfile
            {
                ProfileName  = profileName,
                Description  = (NewProfileDescription ?? "").Trim(),
                Author       = _currentUsername,
                CreatedAt    = DateTime.UtcNow.ToString("o"),
                Mappings     = mappings,
            };

            Services.ControllerProfileService.AddOrUpdateProfile(Platform, Title, profile);
            LoadControllerProfiles();
            SetActiveControllerProfile(profile);

            NewProfileName        = "";
            NewProfileDescription = "";
            ShowNewProfileForm    = false;
            MappingRows.Clear();
            ControllerStatus      = $"✓ Profile \"{profile.ProfileName}\" saved.";
        }
        catch (Exception ex)
        {
            Services.DevLogService.Log($"[ControllerProfile] Create failed: {ex.Message}");
            ControllerStatus = $"Failed to save profile: {ex.Message}";
        }
    }

    [RelayCommand]
    private void DeleteControllerProfile(string profileName)
    {
        Services.ControllerProfileService.DeleteProfile(
            Platform, Title, profileName, _currentUsername);
        LoadControllerProfiles();
        ControllerStatus = $"Profile \"{profileName}\" deleted.";
    }

    /// <summary>
    /// Uploads a named profile to the public Games.Database repository so other users
    /// can discover and download community controller configs.
    /// The stored entry records the author username, profile name, and description.
    /// </summary>
    [RelayCommand]
    private void UploadProfileToDb(string profileName)
    {
        var all     = Services.ControllerProfileService.LoadProfiles(Platform, Title);
        // Match by name only — allow sharing profiles created by others or when
        // the logged-in username doesn't exactly match the stored author field.
        var profile = all.Find(p =>
            string.Equals(p.ProfileName, profileName, StringComparison.OrdinalIgnoreCase));
        if (profile == null)
        {
            ControllerStatus = $"Profile \"{profileName}\" not found.";
            return;
        }

        // Stamp the current username as author when sharing so the uploaded copy
        // is attributed to whoever is doing the sharing.
        if (!string.IsNullOrEmpty(_currentUsername))
            profile.Author = _currentUsername;

        string? titleId  = CurrentTitleId;
        string  title    = Title;
        string  platform = Platform;

        ControllerStatus = "Uploading to Games.Database…";

        _ = System.Threading.Tasks.Task.Run(async () =>
        {
            try
            {
                using var svc = new Services.GitHubDataService();
                await svc.UploadControllerProfileToDatabaseAsync(platform, titleId, title, profile);

                Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                    ControllerStatus = $"✓ Profile \"{profileName}\" shared to database.");
            }
            catch (Exception ex)
            {
                Services.DevLogService.Log($"[ControllerProfile] Upload failed: {ex.Message}");
                Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                    ControllerStatus = $"Upload failed: {ex.Message}");
            }
        });
    }

    /// <summary>
    /// Syncs all local controller profiles for this game to the user's private cloud
    /// data repository so they are available on other devices.
    /// </summary>
    [RelayCommand]
    private void SyncProfilesToCloud()
    {
        if (string.IsNullOrWhiteSpace(_currentUsername)) return;

        string titleKey = CurrentTitleId ?? Title;
        string platform = Platform;
        string username = _currentUsername;
        var profiles    = Services.ControllerProfileService.LoadProfiles(platform, Title);

        IsControllerSyncing = true;
        ControllerStatus    = "Syncing to cloud…";

        _ = System.Threading.Tasks.Task.Run(async () =>
        {
            try
            {
                using var svc = new Services.GitHubDataService();
                await svc.SyncUserControllerProfilesAsync(username, platform, titleKey, profiles);

                Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                {
                    IsControllerSyncing = false;
                    ControllerStatus    = $"✓ {profiles.Count} profile(s) synced to cloud.";
                });
            }
            catch (Exception ex)
            {
                Services.DevLogService.Log($"[ControllerProfile] Sync failed: {ex.Message}");
                Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                {
                    IsControllerSyncing = false;
                    ControllerStatus    = $"Sync failed: {ex.Message}";
                });
            }
        });
    }

    private void LoadControllerProfiles()
    {
        ControllerProfiles.Clear();
        var all = Services.ControllerProfileService.LoadProfiles(Platform, Title);
        foreach (var p in all)
            ControllerProfiles.Add(p);
        HasControllerProfiles = ControllerProfiles.Count > 0;

        // Auto-select the Default profile (or the first available) as active for injection.
        if (ActiveControllerProfile == null && all.Count > 0)
        {
            var defaultProfile = all.Find(p =>
                string.Equals(p.ProfileName, "Default", StringComparison.OrdinalIgnoreCase))
                ?? all[0];
            SetActiveControllerProfile(defaultProfile);
        }
        else if (ActiveControllerProfile == null) ControllerDiagram.Load(null);
    }

    // ── Button mapping editor ────────────────────────────────────────────────
    /// <summary>Rows shown in the button mapping editor (one per controller button).</summary>
    public ObservableCollection<ButtonMappingRowVm> MappingRows { get; } = new();

    /// <summary>
    /// Populates <see cref="MappingRows"/> from the specified profile's mappings
    /// (or from empty defaults when <paramref name="profile"/> is null).
    /// Called when the user clicks "+ New Profile" or "Edit" on an existing profile.
    /// </summary>
    private void BeginProfileEditor(ControllerProfile? profile = null)
    {
        MappingRows.Clear();
        foreach (var btn in Services.ControllerProfileService.ButtonNames)
        {
            ControllerButtonAction action = new();
            if (profile?.Mappings.TryGetValue(btn, out var existing) == true)
                action = existing;

            MappingRows.Add(new ButtonMappingRowVm(btn, action.Press, action.Hold));
        }
        ShowNewProfileForm = true;
    }

    [RelayCommand]
    private void ShowCreateProfileForm()
    {
        NewProfileName        = "";
        NewProfileDescription = "";
        BeginProfileEditor(null);
    }

    [RelayCommand]
    private void ActivateControllerProfile(string profileName)
    {
        var profiles = Services.ControllerProfileService.LoadProfiles(Platform, Title);
        var profile  = profiles.Find(p =>
            string.Equals(p.ProfileName, profileName, StringComparison.OrdinalIgnoreCase));
        if (profile == null) return;
        SetActiveControllerProfile(profile);
        ControllerStatus = $"✓ \"{profileName}\" is now the active profile.";
    }

    /// <summary>
    /// Wired by <see cref="Views.GameDetailView"/> to open the dedicated
    /// <see cref="Views.ControllerConfigWindow"/> editor for a named profile.
    /// Arguments: (platform, gameTitle, authorUsername, profileName).
    /// Falls back to the inline editor when null.
    /// </summary>
    public System.Action<string, string, string, string>? OpenControllerEditorRequested { get; set; }

    [RelayCommand]
    private void EditControllerProfile(string profileName)
    {
        // Prefer the dedicated editor window if the view has wired it.
        if (OpenControllerEditorRequested != null)
        {
            OpenControllerEditorRequested(Platform, Title, _currentUsername, profileName);
            return;
        }

        // Fallback: open inline form.
        var profiles = Services.ControllerProfileService.LoadProfiles(Platform, Title);
        var profile  = profiles.Find(p =>
            string.Equals(p.ProfileName, profileName, StringComparison.OrdinalIgnoreCase));
        if (profile == null) return;

        NewProfileName        = profile.ProfileName;
        NewProfileDescription = profile.Description;
        BeginProfileEditor(profile);
    }


    public System.Action? OnClose { get; set; }

    [RelayCommand]
    private void Close()
    {
        IsModBrowserOpen = false;
        IsModsFullScreen = false;
        OnClose?.Invoke();
    }

    // ── Mod browser (Steam-workshop-style list of the database's mod links) ─────
    private List<GameModEntry> _dbMods = new();
    private List<GameModEntry> _browseMods = new();
    private List<GameModEntry> _switchRepoMods = new();
    private List<string> _switchRepoModTypes = new();
    private int _switchRepoGeneration;
    [ObservableProperty] private bool   _isModBrowserOpen;
    [ObservableProperty] private bool   _isModsInstalledTab = true;
    public bool IsModsBrowseTab => !IsModsInstalledTab;
    public double InstalledTabOpacity => IsModsInstalledTab ? 1.0 : 0.55;
    public double BrowseTabOpacity => IsModsInstalledTab ? 0.55 : 1.0;
    /// <summary>PS2 recomp lives in Mods → Installed and only exists for PS2 games.</summary>
    public bool ShowRecompInMods => IsPs2;
    public bool NoInstalledMods => !IsSwitch && !IsPs2 && InstalledMods.Count == 0 && EmulatorMods.Count == 0;
    partial void OnIsModsInstalledTabChanged(bool value)
    {
        OnPropertyChanged(nameof(HasMoreInstalled));
        OnPropertyChanged(nameof(HasMoreBrowse));
        OnPropertyChanged(nameof(IsModsBrowseTab));
        OnPropertyChanged(nameof(InstalledTabOpacity));
        OnPropertyChanged(nameof(BrowseTabOpacity));
    }
    partial void OnIsPs2Changed(bool value)
    {
        OnPropertyChanged(nameof(ShowRecompInMods));
        OnPropertyChanged(nameof(NoInstalledMods));
    }
    partial void OnIsSwitchChanged(bool value) => OnPropertyChanged(nameof(NoInstalledMods));
    [RelayCommand] private void ShowModsInstalledTab() => IsModsInstalledTab = true;
    [RelayCommand] private void ShowModsBrowseTab() => IsModsInstalledTab = false;

    /// <summary>Browse list = the user's saved URLs for this game, then the database's mods.json entries.</summary>
    private void RebuildBrowseMods()
    {
        var mine = Services.GameLinksService.ForGame(Platform, Title)
            .Where(l => Uri.TryCreate(l.Url, UriKind.Absolute, out _))
            .Select(l => new GameModEntry
            {
                Name = string.IsNullOrWhiteSpace(l.Name) ? l.Url : l.Name,
                Url = l.Url,
                Description = "Your saved link (" + l.Kind + ")",
                Genres = string.IsNullOrWhiteSpace(l.ModType) ? new List<string> { "My link" } : new List<string> { "My link", l.ModType },
            });
        _browseMods = mine.Concat(_switchRepoMods).Concat(_dbMods).ToList();
        var groups = _switchRepoModTypes.Concat(_browseMods.Select(m => m.Group)).Where(g => g.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(g => g, StringComparer.OrdinalIgnoreCase).ToList();
        ModFilters.Clear();
        if (IsSwitch)
        {
            ModFilters.Add("All");
            foreach (var g in groups) ModFilters.Add(g);
        }
        if (!ModFilters.Contains(SelectedModFilter)) SelectedModFilter = "All";
        OnPropertyChanged(nameof(HasModFilters));
        RefreshModList();
    }
    [ObservableProperty] private string _modSearchText = "";
    public ObservableCollection<GameModEntry> FilteredMods { get; } = new();
    /// <summary>Category chips for the Browse tab ("All", "Drivers", "Tracks"…).</summary>
    public ObservableCollection<string> ModFilters { get; } = new();
    public bool HasModFilters => ModFilters.Count > 0;
    [ObservableProperty] private string _selectedModFilter = "All";
    partial void OnSelectedModFilterChanged(string value) => RefreshModList();
    [RelayCommand] private void SelectModFilter(string? f) => SelectedModFilter = string.IsNullOrEmpty(f) ? "All" : f;
    public bool HasDbMods => _browseMods.Count > 0;
    public bool NoModsFound => FilteredMods.Count == 0;

    partial void OnModSearchTextChanged(string value) => RefreshModList();

    private void RefreshModList()
    {
        var term = (ModSearchText ?? "").Trim();
        FilteredMods.Clear();
        string filter = SelectedModFilter ?? "All";
        var matches = _browseMods.Where(m => (filter == "All" || string.Equals(m.Group, filter, StringComparison.OrdinalIgnoreCase)) && (term.Length == 0
                     || m.Name.Contains(term, StringComparison.OrdinalIgnoreCase)
                     || m.Genres.Any(g => g.Contains(term, StringComparison.OrdinalIgnoreCase)))).ToList();
        FilteredModsTotal = matches.Count;
        foreach (var m in matches.Take(ModsCap))
            FilteredMods.Add(m);
        OnPropertyChanged(nameof(BrowseAllLabel));
        OnPropertyChanged(nameof(HasMoreBrowse));
        OnPropertyChanged(nameof(HasDbMods));
        OnPropertyChanged(nameof(NoModsFound));
    }

    [RelayCommand] private void CloseModBrowser()
    {
        // B / Close first leaves the full-screen "All" view, then closes the menu.
        if (IsModsFullScreen) { IsModsFullScreen = false; return; }
        IsModBrowserOpen = false;
    }

    private const int ModsPreviewCount = 5;
    [ObservableProperty] private bool _isModsFullScreen;
    private int ModsCap => IsModsFullScreen ? int.MaxValue : ModsPreviewCount;
    /// <summary>Total items behind the compact Installed list (Ryujinx + emulator + detected mods).</summary>
    public string InstalledAllLabel => $"All ({SwitchMods.Count + FilteredEmulatorModsTotal + FilteredInstalledModsTotal})";
    public bool HasMoreInstalled => IsModsInstalledTab && !IsModsFullScreen && (SwitchMods.Count > ModsPreviewCount
        || FilteredEmulatorModsTotal > ModsPreviewCount || FilteredInstalledModsTotal > ModsPreviewCount);
    public string BrowseAllLabel => $"All ({FilteredModsTotal})";
    public bool HasMoreBrowse => !IsModsInstalledTab && !IsModsFullScreen && FilteredModsTotal > ModsPreviewCount;
    private int FilteredModsTotal, FilteredInstalledModsTotal, FilteredEmulatorModsTotal;
    public ObservableCollection<RyujinxModVm> SwitchModsShown { get; } = new();

    [RelayCommand] private void ShowAllMods() => IsModsFullScreen = true;

    partial void OnIsModsFullScreenChanged(bool value)
    {
        RefreshModList();
        RefreshInstalledMods();
        RefreshSwitchModsShown();
    }

    private void RefreshSwitchModsShown()
    {
        SwitchModsShown.Clear();
        foreach (var m in SwitchMods.Take(ModsCap)) SwitchModsShown.Add(m);
        OnPropertyChanged(nameof(InstalledAllLabel));
        OnPropertyChanged(nameof(HasMoreInstalled));
    }

    // ── Mods: installed detection, URLs with type presets, Steam Workshop ───────
    public ObservableCollection<InstalledMod> InstalledMods { get; } = new();
    public string[] ModTypeNames { get; } = GameModsService.PresetNames;
    [ObservableProperty] private string _detectedModFolders = "";
    [ObservableProperty] private string _newModName = "";
    [ObservableProperty] private string _newModUrl = "";
    [ObservableProperty] private int    _newModTypeIndex;
    [ObservableProperty] private string _modsStatus = "";
    [ObservableProperty] private string _workshopInput = "";
    [ObservableProperty] private bool   _isWorkshopBusy;
    public bool HasInstalledMods => FilteredInstalledMods.Count > 0;
    public bool HasWorkshop => _steamAppId > 0 && string.Equals(Platform, "PC", StringComparison.OrdinalIgnoreCase);

    /// <summary>Folder used to look for mod sub-folders: the install folder, the saved exe's folder, or the Steam library copy.</summary>
    private string? ResolveModsRoot()
    {
        if (!string.IsNullOrEmpty(ActiveDrivePath) && Directory.Exists(ActiveDrivePath)) return ActiveDrivePath;
        var exe = GameSettingsService.Load(Title).ExePath;
        if (!string.IsNullOrEmpty(exe) && File.Exists(exe) && Path.GetDirectoryName(exe) is { } d) return d;
        return GameModsService.FindSteamGameDir(_steamAppId);
    }

    private void RefreshInstalledMods()
    {
        var root = ResolveModsRoot();
        InstalledMods.Clear();
        foreach (var m in GameModsService.ScanInstalled(root, _steamAppId)) InstalledMods.Add(m);
        var folders = GameModsService.DetectModFolders(root);
        DetectedModFolders = folders.Count == 0 ? "" :
            "Detected mod folders: " + string.Join(", ", folders.Select(f => $"{Path.GetFileName(f.Path)} ({f.Type.Name})"));
        AddPlatformContent();
        ApplyInstalledFilter();
        OnPropertyChanged(nameof(HasInstalledMods));
        OnPropertyChanged(nameof(HasWorkshop));
        OnPropertyChanged(nameof(NoInstalledMods));
        _ = RefreshEmulatorModsAsync();
    }

    // ── Emulator-level mods: Xenia optimized settings, PS2 HD texture packs ─────
    public ObservableCollection<EmulatorModVm> EmulatorMods { get; } = new();
    public bool HasEmulatorMods => FilteredEmulatorMods.Count > 0;

    // Installed tab search + type chips ("All", "Usermaps", "DLC", "Patch"…)
    public ObservableCollection<InstalledMod> FilteredInstalledMods { get; } = new();
    public ObservableCollection<EmulatorModVm> FilteredEmulatorMods { get; } = new();
    public ObservableCollection<string> InstalledFilters { get; } = new();
    public bool HasInstalledFilters => InstalledFilters.Count > 2;
    [ObservableProperty] private string _installedSearchText = "";
    [ObservableProperty] private string _selectedInstalledFilter = "All";
    partial void OnInstalledSearchTextChanged(string value) => ApplyInstalledFilter();
    partial void OnSelectedInstalledFilterChanged(string value) => ApplyInstalledFilter();
    [RelayCommand] private void SelectInstalledFilter(string? f) => SelectedInstalledFilter = string.IsNullOrEmpty(f) ? "All" : f;
    /// <summary>Group chips for installed Switch mods ("Drivers", "Tracks"…) taken from the first Source folder segment.</summary>
    public ObservableCollection<string> InstalledGroups { get; } = new();
    public bool HasInstalledGroups => InstalledGroups.Count > 2;
    [ObservableProperty] private string _selectedInstalledGroup = "All";
    partial void OnSelectedInstalledGroupChanged(string value) => ApplyInstalledFilter();
    [RelayCommand] private void SelectInstalledGroup(string? f) => SelectedInstalledGroup = string.IsNullOrEmpty(f) ? "All" : f;
    private static string GroupOf(InstalledMod m) => (m.Source ?? "").Split(" › ")[0].Trim();
    public bool NoInstalledMatches => InstalledMods.Count + EmulatorMods.Count > 0 && FilteredInstalledMods.Count + FilteredEmulatorMods.Count == 0;
    public bool HasAnyInstalled => InstalledMods.Count + EmulatorMods.Count > 0;

    private void ApplyInstalledFilter()
    {
        var types = InstalledMods.Select(m => m.TypeName).Concat(EmulatorMods.Select(m => m.TypeName))
            .Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(t => t, StringComparer.OrdinalIgnoreCase).ToList();
        if (!InstalledFilters.Skip(1).SequenceEqual(types))
        {
            InstalledFilters.Clear();
            InstalledFilters.Add("All");
            foreach (var t in types) InstalledFilters.Add(t);
            OnPropertyChanged(nameof(HasInstalledFilters));
        }
        if (!InstalledFilters.Contains(SelectedInstalledFilter)) { SelectedInstalledFilter = "All"; return; }

        var groups = InstalledMods.Where(m => m.RyujinxKind == "Mod" && m.Source != m.TypeName).Select(GroupOf)
            .Where(g => g.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(g => g, StringComparer.OrdinalIgnoreCase).ToList();
        if (!InstalledGroups.Skip(1).SequenceEqual(groups))
        {
            InstalledGroups.Clear();
            InstalledGroups.Add("All");
            foreach (var g in groups) InstalledGroups.Add(g);
            OnPropertyChanged(nameof(HasInstalledGroups));
        }
        if (!InstalledGroups.Contains(SelectedInstalledGroup)) { SelectedInstalledGroup = "All"; return; }

        string term = (InstalledSearchText ?? "").Trim();
        bool Ok(string name, string type, string extra) =>
            (SelectedInstalledFilter == "All" || string.Equals(type, SelectedInstalledFilter, StringComparison.OrdinalIgnoreCase))
            && (term.Length == 0 || name.Contains(term, StringComparison.OrdinalIgnoreCase)
                || type.Contains(term, StringComparison.OrdinalIgnoreCase) || extra.Contains(term, StringComparison.OrdinalIgnoreCase));

        FilteredInstalledMods.Clear();
        var installed = InstalledMods.Where(m => Ok(m.Name, m.TypeName, m.Source ?? "")
                     && (SelectedInstalledGroup == "All" || string.Equals(GroupOf(m), SelectedInstalledGroup, StringComparison.OrdinalIgnoreCase))).ToList();
        FilteredInstalledModsTotal = installed.Count;
        foreach (var m in installed.Take(ModsCap)) FilteredInstalledMods.Add(m);
        FilteredEmulatorMods.Clear();
        var emu = EmulatorMods.Where(m => Ok(m.Name, m.TypeName, m.Description)).ToList();
        FilteredEmulatorModsTotal = emu.Count;
        foreach (var m in emu.Take(ModsCap)) FilteredEmulatorMods.Add(m);
        RefreshSwitchModsShown();
        OnPropertyChanged(nameof(HasInstalledMods));
        OnPropertyChanged(nameof(HasEmulatorMods));
        OnPropertyChanged(nameof(NoInstalledMods));
        OnPropertyChanged(nameof(NoInstalledMatches));
        OnPropertyChanged(nameof(HasAnyInstalled));
    }
    [ObservableProperty] private string _emulatorModsStatus = "";
    private int _emulatorModsGeneration;

    private string? PlatformDirForCurrentGame() =>
        EmulatorModsService.PlatformDirForRom(ResolveIsoPath() ?? _currentLocalRom?.FilePath);

    /// <summary>Adds Roms/&lt;Platform&gt;/Mods|DLC|Updates entries that belong to this game to the Installed list.</summary>
    private void AddPlatformContent()
    {
        var dir = PlatformDirForCurrentGame();
        if (dir != null)
            foreach (var m in EmulatorModsService.ScanPlatformContent(dir, Title, ResolveKnownTitleIdsForCurrentGame(), includeMods: !IsSwitch, includeDlc: !IsSwitch))
                InstalledMods.Add(m);

        if (IsSwitch)
        {
            string root = DownloadPathResolver.ResolveRoot(AppSettingsService.Load().Downloads.RootFolder);
            string? dlcJson = _ryujinxModsJsonPath == null ? null : Services.RyujinxModService.GetDlcJsonPath(_ryujinxModsJsonPath);
            foreach (var (kind, category, sub) in new[] { ("Mod", DownloadPathResolver.CategoryMod, "Mods"), ("DLC", DownloadPathResolver.CategoryDlc, "DLC") })
            {
                var dirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                if (dir != null) dirs.Add(Path.Combine(dir, sub));
                dirs.Add(DownloadPathResolver.Resolve(root, "Switch", category));
                var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (string d in dirs)
                    foreach (var mod in EmulatorModsService.ScanSwitchContent(d, Title, kind))
                    {
                        if (!seen.Add(mod.Path)) continue;
                        if (_ryujinxModsJsonPath != null)
                        {
                            if (kind == "Mod") mod.EnabledOverride = Services.RyujinxModService.IsModEnabled(_ryujinxModsJsonPath, mod.Path);
                            else mod.EnabledOverride = dlcJson == null ? null : Services.RyujinxModService.GetDlcEnabled(dlcJson, mod.Path);
                        }
                        else mod.EnabledOverride = false;
                        InstalledMods.Add(mod);
                    }
            }
        }
    }

    private async System.Threading.Tasks.Task RefreshEmulatorModsAsync()
    {
        int gen = ++_emulatorModsGeneration;
        EmulatorMods.Clear();
        EmulatorModsStatus = "";
        ApplyInstalledFilter();
        try
        {
            if (string.Equals(Platform, "Xbox 360", StringComparison.OrdinalIgnoreCase))
            {
                var emu = EmulatorSettingsService.Load("Xbox 360").EmulatorPath;
                if (string.IsNullOrEmpty(emu)) return;
                foreach (var id in ResolveKnownTitleIdsForCurrentGame().Where(EmulatorModsService.IsXeniaTitleId))
                {
                    var toml = await EmulatorModsService.EnsureXeniaSettingsAsync(id);
                    if (gen != _emulatorModsGeneration) return;
                    if (toml == null) continue;
                    EmulatorMods.Add(new EmulatorModVm
                    {
                        Name = $"Optimized Xenia settings ({id})",
                        Description = "Community-tuned Xenia config from xenia-manager/optimized-settings; auto-updated.",
                        Icon = "⚙", Kind = "Xenia", EmulatorPath = emu, TitleId = id, SourcePath = toml,
                        Enabled = EmulatorModsService.IsXeniaSettingsEnabled(emu, id, toml),
                    });
                }
                foreach (var patch in EmulatorModsService.FindXeniaPatches(emu, ResolveKnownTitleIdsForCurrentGame()))
                {
                    var (pid, pname) = EmulatorModsService.ParsePatchFileName(patch);
                    EmulatorMods.Add(new EmulatorModVm
                    {
                        Name = $"Patch: {pname}",
                        Description = $"Xenia patch file ({Path.GetFileName(patch)}) · use ⚙ Settings to switch individual patches.",
                        Icon = "🩹", Kind = "XeniaPatch", EmulatorPath = emu, TitleId = pid, SourcePath = patch,
                        Enabled = EmulatorModsService.IsXeniaPatchEnabled(patch),
                    });
                }
            }
            else if (IsPs2)
            {
                var emu = EmulatorSettingsService.Load("PS2").EmulatorPath;
                if (string.IsNullOrEmpty(emu)) return;
                foreach (var pack in EmulatorModsService.FindTexturePacks(PlatformDirForCurrentGame(), Title, ResolveKnownTitleIdsForCurrentGame()))
                    EmulatorMods.Add(new EmulatorModVm
                    {
                        Name = $"HD Texture pack ({pack.TitleId})",
                        Description = $"{(pack.IsArchive ? "Archive" : "Folder")} · installed into PCSX2 textures/{pack.TitleId} when enabled.",
                        Icon = "🖼", Kind = "Pcsx2Textures", EmulatorPath = emu, TitleId = pack.TitleId,
                        SourcePath = pack.SourcePath, Pack = pack,
                        Enabled = EmulatorModsService.IsTexturePackEnabled(emu, pack),
                    });
            }
        }
        catch (Exception ex) { EmulatorModsStatus = "Could not load emulator mods: " + ex.Message; }
        ApplyInstalledFilter();
    }

    // ── Xenia settings editor (per-title config toml: switches for booleans, text for the rest) ──
    private List<XeniaSettingVm> _allXeniaSettings = new();
    private EmulatorModVm? _xeniaEditMod;
    public ObservableCollection<XeniaSettingVm> XeniaSettings { get; } = new();
    [ObservableProperty] private bool   _showXeniaEditor;
    [ObservableProperty] private string _xeniaEditorTitle = "";
    [ObservableProperty] private string _xeniaFilter = "";
    [ObservableProperty] private string _xeniaEditorStatus = "";
    partial void OnXeniaFilterChanged(string value) => ApplyXeniaFilter();

    private void ApplyXeniaFilter()
    {
        var f = (XeniaFilter ?? "").Trim();
        XeniaSettings.Clear();
        foreach (var s in _allXeniaSettings.Where(s => f.Length == 0 || s.Label.Contains(f, StringComparison.OrdinalIgnoreCase)))
            XeniaSettings.Add(s);
    }

    [RelayCommand]
    private void OpenXeniaSettings(EmulatorModVm? mod)
    {
        if (mod == null || !mod.HasSettingsButton) return;
        try
        {
            if (mod.IsXeniaPatch)
            {
                if (!File.Exists(mod.SourcePath)) { EmulatorModsStatus = "Patch file not found."; return; }
                _xeniaEditMod = mod;
                var list = new List<XeniaSettingVm>();
                string lastName = "";
                foreach (var t in EmulatorModsService.ParseToml(File.ReadAllText(mod.SourcePath)))
                {
                    if (t.Key == "name") { lastName = t.Value.Trim('"'); continue; }
                    if (t.Key != "is_enabled") continue;
                    list.Add(new XeniaSettingVm
                    {
                        Section = t.Section, Key = t.Key, Line = t.Line, IsBool = true,
                        OriginalValue = t.Value, Value = t.Value,
                        DisplayName = lastName.Length > 0 ? lastName : $"Patch {list.Count + 1}",
                    });
                }
                _allXeniaSettings = list;
                XeniaFilter = "";
                ApplyXeniaFilter();
                XeniaEditorTitle = $"Xenia patches · {mod.TitleId}";
                XeniaEditorStatus = list.Count == 0 ? "This patch file has no patches." : "";
                ShowXeniaEditor = true;
                return;
            }
            string cfg = EmulatorModsService.EnsureXeniaConfigForEditing(mod.EmulatorPath, mod.TitleId, mod.SourcePath);
            if (!File.Exists(cfg)) { EmulatorModsStatus = "No Xenia config found for this game."; return; }
            _xeniaEditMod = mod;
            _allXeniaSettings = EmulatorModsService.ParseToml(File.ReadAllText(cfg))
                .Select(t => new XeniaSettingVm
                {
                    Section = t.Section, Key = t.Key, Line = t.Line, IsBool = t.IsBool,
                    OriginalValue = t.Value, Value = t.Value,
                }).ToList();
            XeniaFilter = "";
            ApplyXeniaFilter();
            XeniaEditorTitle = $"Xenia settings · {mod.TitleId}";
            XeniaEditorStatus = _allXeniaSettings.Count == 0 ? "This config has no editable settings." : "";
            ShowXeniaEditor = true;
        }
        catch (Exception ex) { EmulatorModsStatus = "Could not open settings: " + ex.Message; }
    }

    [RelayCommand]
    private void SaveXeniaSettings()
    {
        var mod = _xeniaEditMod;
        if (mod == null) return;
        try
        {
            if (mod.IsXeniaPatch)
            {
                var edits = _allXeniaSettings.Where(s => s.IsChanged)
                    .Select(s => new EmulatorModsService.TomlSetting(s.Section, s.Key, s.Value, s.Line)).ToList();
                if (edits.Count > 0)
                    File.WriteAllText(mod.SourcePath, EmulatorModsService.ApplyToml(File.ReadAllText(mod.SourcePath), edits));
                mod.Enabled = EmulatorModsService.IsXeniaPatchEnabled(mod.SourcePath);
                EmulatorModsStatus = $"✓  Saved {edits.Count} patch change(s).";
                ShowXeniaEditor = false;
                return;
            }
            string cfg = EmulatorModsService.XeniaConfigPath(mod.EmulatorPath, mod.TitleId);
            var changed = _allXeniaSettings.Where(s => s.IsChanged)
                .Select(s => new EmulatorModsService.TomlSetting(s.Section, s.Key, s.Value, s.Line)).ToList();
            if (changed.Count > 0 && !File.Exists(cfg + EmulatorModsService.ManagedMarker) && !File.Exists(cfg + ".gameos-bak"))
                File.Copy(cfg, cfg + ".gameos-bak");
            if (changed.Count > 0)
                File.WriteAllText(cfg, EmulatorModsService.ApplyToml(File.ReadAllText(cfg), changed));
            EmulatorModsService.MarkXeniaConfigManaged(mod.EmulatorPath, mod.TitleId);
            mod.Enabled = true;
            EmulatorModsStatus = $"✓  Saved {changed.Count} setting(s).";
            ShowXeniaEditor = false;
        }
        catch (Exception ex) { XeniaEditorStatus = "Failed to save: " + ex.Message; }
    }

    [RelayCommand] private void CloseXeniaSettings() => ShowXeniaEditor = false;

    [RelayCommand]
    private async System.Threading.Tasks.Task ToggleEmulatorMod(EmulatorModVm? mod)
    {
        if (mod == null) return;
        try
        {
            bool enable = !mod.Enabled;
            if (mod.Kind == "Xenia")
            {
                if (enable) EmulatorModsService.EnableXeniaSettings(mod.EmulatorPath, mod.TitleId, mod.SourcePath);
                else EmulatorModsService.DisableXeniaSettings(mod.EmulatorPath, mod.TitleId);
            }
            else if (mod.Kind == "XeniaPatch") EmulatorModsService.SetXeniaPatchEnabled(mod.SourcePath, enable);
            else if (mod.Pack != null)
            {
                EmulatorModsStatus = enable ? "Installing texture pack…" : "Removing…";
                var pack = mod.Pack; var emu = mod.EmulatorPath;
                await System.Threading.Tasks.Task.Run(() =>
                {
                    if (enable) EmulatorModsService.EnableTexturePack(emu, pack);
                    else EmulatorModsService.DisableTexturePack(emu, pack);
                });
            }
            mod.Enabled = enable;
            EmulatorModsStatus = enable ? "✓  Enabled." : "✓  Disabled.";
        }
        catch (Exception ex) { EmulatorModsStatus = "Failed: " + ex.Message; }
    }

    [RelayCommand]
    private void AddModUrl()
    {
        var url = (NewModUrl ?? "").Trim();
        if (!Uri.TryCreate(url, UriKind.Absolute, out var u) || (u.Scheme != Uri.UriSchemeHttp && u.Scheme != Uri.UriSchemeHttps))
        {
            ModsStatus = "Enter a valid http(s) URL.";
            return;
        }
        var type = ModTypeNames[Math.Clamp(NewModTypeIndex, 0, ModTypeNames.Length - 1)];
        GameLinksService.Add(Platform, Title, NewModName, url, GameLink.KindMod, type);
        NewModUrl = ""; NewModName = "";
        ModsStatus = "Saved mod link (" + type + ").";
        RebuildBrowseMods();
    }

    [RelayCommand]
    private void OpenSteamWorkshop()
    {
        if (_steamAppId <= 0) return;
        OpenModUrl(new GameModEntry { Url = GameModsService.WorkshopUrl(_steamAppId) });
    }

    [RelayCommand]
    private async System.Threading.Tasks.Task DownloadWorkshopItem()
    {
        var id = GameModsService.ParseWorkshopId(WorkshopInput);
        if (id == null) { ModsStatus = "Paste a Steam Workshop item URL or ID."; return; }
        IsWorkshopBusy = true;
        try
        {
            var progress = new Progress<string>(m => ModsStatus = m);
            if (await GameModsService.DownloadWorkshopItemAsync(_steamAppId, id, progress) != null) WorkshopInput = "";
            RefreshInstalledMods();
        }
        finally { IsWorkshopBusy = false; }
    }

    /// <summary>Enable = extract the archived mod to a folder; Disable = pack the folder back into an archive.</summary>
    [RelayCommand]
    private async System.Threading.Tasks.Task ToggleInstalledMod(InstalledMod? mod)
    {
        if (mod == null || !mod.CanToggle) return;
        if (mod.RyujinxKind != null)
        {
            if (_ryujinxModsJsonPath == null)
            {
                ModsStatus = "Ryujinx / TitleID not found — configure Ryujinx for Switch and make sure the game has a TitleID.";
                return;
            }
            try
            {
                bool on = !mod.Enabled;
                string jsonPath = _ryujinxModsJsonPath;
                if (mod.RyujinxKind == "DLC")
                {
                    bool ok = await System.Threading.Tasks.Task.Run(() =>
                        Services.RyujinxModService.SetDlcEnabled(Services.RyujinxModService.GetDlcJsonPath(jsonPath), mod.Path, on));
                    ModsStatus = ok ? (on ? "✓  DLC enabled in Ryujinx." : "✓  DLC disabled in Ryujinx.")
                                    : "This DLC is not registered with Ryujinx yet — add it once via Ryujinx ▸ Manage DLC, then toggle it here.";
                }
                else
                {
                    ModsStatus = on ? $"Adding {mod.Name} to Ryujinx…" : $"Disabling {mod.Name}…";
                    await System.Threading.Tasks.Task.Run(() => Services.RyujinxModService.SetModEnabled(jsonPath, mod.Path, on));
                    ModsStatus = on ? "✓  Mod enabled in Ryujinx." : "✓  Mod disabled in Ryujinx.";
                    LoadSwitchMods();
                }
            }
            catch (Exception ex) { ModsStatus = "Failed: " + ex.Message; }
            RefreshInstalledMods();
            return;
        }
        try
        {
            bool enable = !mod.Enabled;
            ModsStatus = enable ? $"Extracting {mod.Name}…" : $"Archiving {mod.Name}…";
            await System.Threading.Tasks.Task.Run(() =>
            {
                if (enable) GameModsService.EnableArchivedMod(mod.Path);
                else GameModsService.DisableModToArchive(mod.Path);
            });
            ModsStatus = enable ? "✓  Mod enabled (extracted)." : "✓  Mod disabled (archived).";
        }
        catch (Exception ex) { ModsStatus = "Failed: " + ex.Message; }
        RefreshInstalledMods();
    }

    [RelayCommand]
    private void OpenInstalledMod(InstalledMod? mod)
    {
        if (mod == null) return;
        OpenWithSystem(mod.IsDirectory ? mod.Path : (Path.GetDirectoryName(mod.Path) ?? mod.Path));
    }

    [RelayCommand]
    private void DeleteInstalledMod(InstalledMod? mod)
    {
        if (mod == null) return;
        try { GameModsService.Delete(mod); ModsStatus = "Deleted " + mod.Name; }
        catch (Exception ex) { ModsStatus = "Delete failed: " + ex.Message; }
        RefreshInstalledMods();
    }

    [RelayCommand]
    private void MoveInstalledMod(InstalledMod? mod)
    {
        if (mod == null || BrowseCustomSaveRequested == null) return;
        BrowseCustomSaveRequested(true, dest =>
        {
            try { GameModsService.Move(mod, dest); ModsStatus = "Moved " + mod.Name; }
            catch (Exception ex) { ModsStatus = "Move failed: " + ex.Message; }
            RefreshInstalledMods();
        });
    }

    // ── First-run launch target prompt ──────────────────────────────────────────
    [ObservableProperty] private bool   _showLaunchTargetPrompt;
    [ObservableProperty] private string _launchTargetPromptPath = "";
    public string LaunchTargetPromptText => IsRom
        ? "Choose the ROM file to launch this game with. It is saved for next time."
        : HasLaunchPromptLaunchers
            ? "How should this game run? Pick a launcher, or set the exe in Game Settings. It is saved for next time."
            : "Set the game's executable in Game Settings.";

    /// <summary>Launchers (Steam / Epic Games) that can start this game, offered in the first-run prompt.</summary>
    public ObservableCollection<string> LaunchPromptLaunchers { get; } = new();
    public bool HasLaunchPromptLaunchers => LaunchPromptLaunchers.Count > 0;

    private List<string> AvailableLaunchers()
    {
        var l = new List<string>();
        if (_steamAppId > 0) l.Add("Steam");
        if (EpicLaunchUrl() != null) l.Add("Epic Games");
        return l;
    }

    [RelayCommand]
    private void ChooseLaunchLauncher(string? launcher)
    {
        if (string.IsNullOrEmpty(launcher)) return;
        var saved = GameSettingsService.Load(Title);
        saved.GameTitle = Title;
        saved.LaunchMode = launcher;
        GameSettingsService.Save(saved);
        ShowLaunchTargetPrompt = false;
        LaunchGame();
    }

    private bool TryLaunchViaSteam()
    {
        if (_steamAppId <= 0) return false;
        try { System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo { FileName = $"steam://launch/{_steamAppId}", UseShellExecute = true }); return true; }
        catch (Exception ex) { DevLogService.Log($"[LaunchGame] Steam launch failed for AppId {_steamAppId}: {ex.Message}"); return false; }
    }

    /// <summary>True when the user already set this game up in Game Settings (exe, ROM or launch entries).</summary>
    private static bool HasGameSettingsSetup(GameSettings saved) =>
        !string.IsNullOrEmpty(saved.ExePath) && File.Exists(saved.ExePath)
        || !string.IsNullOrEmpty(saved.RomPath) && File.Exists(saved.RomPath)
        || saved.PreLaunch.Any(e => e.Enabled) || saved.DuringLaunch.Any(e => e.Enabled);

    [RelayCommand]
    private void OpenSettingsFromLaunchPrompt()
    {
        ShowLaunchTargetPrompt = false;
        OpenSettings();
        SettingsStatus = IsRom ? "Set the ROM file here, then press Play." : "Choose the game's exe here, then press Play.";
    }

    private bool NeedsLaunchTarget(GameSettings saved)
    {
        if (HasGameSettingsSetup(saved) && (saved.LaunchMode == null || saved.LaunchMode == "exe" || AvailableLaunchers().Contains(saved.LaunchMode))) return false;
        if (IsRom)
        {
            if (!string.IsNullOrEmpty(saved.RomPath) && File.Exists(saved.RomPath)) return false;
            return !(_driveInstances.Count > 0 && !string.IsNullOrEmpty(_driveInstances[0].ExecutablePath));
        }
        if (saved.LaunchMode != null) return !(saved.LaunchMode == "exe" ? !string.IsNullOrEmpty(saved.ExePath) && IsLaunchTargetAvailable(saved.ExePath) : AvailableLaunchers().Contains(saved.LaunchMode));
        if (AvailableLaunchers().Count > 0) return true;
        if (!string.IsNullOrEmpty(saved.ExePath) && IsLaunchTargetAvailable(saved.ExePath)) return false;
        return !(_driveInstances.Count > 0 && !string.IsNullOrEmpty(_driveInstances[0].ExecutablePath));
    }

    [RelayCommand]
    private void BrowseLaunchTargetPrompt() => BrowseLaunchPathRequested?.Invoke(p => LaunchTargetPromptPath = p);

    [RelayCommand] private void CancelLaunchTargetPrompt() => ShowLaunchTargetPrompt = false;

    [RelayCommand]
    private void ConfirmLaunchTargetPrompt()
    {
        var path = (LaunchTargetPromptPath ?? "").Trim();
        if (path.Length == 0 || !File.Exists(path)) return;
        var saved = GameSettingsService.Load(Title);
        saved.GameTitle = Title;
        if (IsRom) saved.RomPath = path; else { saved.ExePath = path; saved.LaunchMode = "exe"; }
        GameSettingsService.Save(saved);
        ShowLaunchTargetPrompt = false;
        LaunchGame();
    }

    [RelayCommand]
    private void ToggleModDetail(GameModEntry? mod)
    {
        if (mod != null) mod.IsExpanded = !mod.IsExpanded;
    }

    /// <summary>Opens a URL in the built-in browser, tied to this game (platform, title, url).</summary>
    public Action<string, string, string>? OnOpenUrlInBrowser { get; set; }

    // ── Share mods with friends ───────────────────────────────────────────────
    /// <summary>Set by MainViewModel: returns the logged-in user's friends.</summary>
    public Func<System.Threading.Tasks.Task<System.Collections.Generic.List<string>>>? GetFriendsForShare { get; set; }
    /// <summary>Set by MainViewModel: sends a (hidden) message to a friend.</summary>
    public Func<string, string, System.Threading.Tasks.Task>? SendHiddenMessage { get; set; }

    // ── Play together (guests control the game from their own controller) ────
    /// <summary>Set by MainViewModel: starts the party stream and invites the friends.</summary>
    public Func<WatchPartyRequest, Action<IReadOnlyList<string>>, System.Threading.Tasks.Task<bool>>? StartPlayTogether { get; set; }
    public Action? EndPlayTogether { get; set; }
    public ObservableCollection<PlayTogetherFriend> PlayTogetherFriends { get; } = new();
    [ObservableProperty] private bool   _playTogetherActive;
    [ObservableProperty] private string _playTogetherStatus = "";
    public bool ShowPlayTogether => OperatingSystem.IsWindows();

    private async System.Threading.Tasks.Task LoadPlayTogetherFriendsAsync()
    {
        try
        {
            var friends = GetFriendsForShare == null ? new() : await GetFriendsForShare();
            PlayTogetherFriends.Clear();
            foreach (var f in friends.OrderBy(f => f, StringComparer.OrdinalIgnoreCase)) PlayTogetherFriends.Add(new PlayTogetherFriend(f));
        }
        catch { }
    }

    [RelayCommand]
    private async System.Threading.Tasks.Task StartPlayTogetherSession()
    {
        var picked = PlayTogetherFriends.Where(f => f.Picked).Select(f => f.Name).ToList();
        if (StartPlayTogether == null || picked.Count == 0) { PlayTogetherStatus = "Pick at least one friend."; return; }
        PlayTogetherActive = true;
        PlayTogetherStatus = "Starting…";
        var req = new WatchPartyRequest { Title = Title, MediaType = "game", Friends = picked, AllowControl = true };
        bool ok;
        try { ok = await StartPlayTogether(req, lines => Avalonia.Threading.Dispatcher.UIThread.Post(() => PlayTogetherStatus = string.Join("\n", lines))); }
        catch (Exception ex) { PlayTogetherStatus = "Could not start: " + ex.Message; PlayTogetherActive = false; return; }
        if (!ok) { PlayTogetherActive = false; return; }
        PlayTogetherStatus = "Live: friends who accept can play with their own controller while the game runs on this PC. Controllers need ViGEmBus.\n" + PlayTogetherStatus;
    }

    [RelayCommand]
    private void StopPlayTogetherSession()
    {
        EndPlayTogether?.Invoke();
        PlayTogetherActive = false;
        PlayTogetherStatus = "Stopped.";
    }

    public System.Collections.ObjectModel.ObservableCollection<string> ShareFriends { get; } = new();
    [ObservableProperty] private bool   _isSharePickerOpen;
    [ObservableProperty] private bool   _isShareBusy;
    [ObservableProperty] private string _shareStatus = "";
    [ObservableProperty] private string _shareTitle = "";
    private Func<System.Threading.Tasks.Task<Services.ModSharePayload>>? _sharePayloadFactory;

    private async System.Threading.Tasks.Task OpenSharePicker(string title, Func<System.Threading.Tasks.Task<Services.ModSharePayload>> factory)
    {
        ShareFriends.Clear();
        ShareStatus = "";
        ShareTitle = title;
        _sharePayloadFactory = factory;
        IsSharePickerOpen = true;
        try
        {
            var friends = GetFriendsForShare == null ? new() : await GetFriendsForShare();
            foreach (var f in friends.OrderBy(f => f, StringComparer.OrdinalIgnoreCase)) ShareFriends.Add(f);
            if (ShareFriends.Count == 0) ShareStatus = "No friends to share with yet (sign in and add friends first).";
        }
        catch (Exception ex) { ShareStatus = "Could not load friends: " + ex.Message; }
    }

    /// <summary>Browse list: shares the mod URL; the friend can Accept (adds the link for this game) or Decline.</summary>
    [RelayCommand]
    private System.Threading.Tasks.Task ShareBrowsedMod(GameModEntry? mod)
    {
        if (mod == null || string.IsNullOrWhiteSpace(mod.Url)) return System.Threading.Tasks.Task.CompletedTask;
        return OpenSharePicker("Share “" + mod.Name + "”", () => System.Threading.Tasks.Task.FromResult(new Services.ModSharePayload
        {
            Kind = "link", Name = mod.Name, Url = mod.Url, Platform = Platform, Game = Title, ModType = "Mod",
        }));
    }

    /// <summary>Installed list: seeds the mod files as a torrent and shares the magnet.</summary>
    [RelayCommand]
    private System.Threading.Tasks.Task ShareInstalledMod(InstalledMod? mod)
    {
        if (mod == null) return System.Threading.Tasks.Task.CompletedTask;
        return OpenSharePicker("Share “" + mod.Name + "” (files)", async () =>
        {
            string magnet = await Services.DownloadManagerService.Instance.SeedPathAsync(mod.Path);
            return new Services.ModSharePayload
            {
                Kind = "torrent", Name = mod.Name, Url = magnet, Platform = Platform, Game = Title, ModType = mod.TypeName ?? "Mod",
                Folders = ModShareFolders(mod.Path),
            };
        });
    }

    /// <summary>Subfolders between Mods/{Game}/ and the mod, so the receiver stores it in the same layout.</summary>
    private List<string> ModShareFolders(string path)
    {
        string game = PlatformHelper.StripSpecialSymbols(Title);
        var parts = (Path.GetDirectoryName(path) ?? "").Split(new[] { '\\', '/' }, StringSplitOptions.RemoveEmptyEntries).ToList();
        int i = parts.FindLastIndex(x => string.Equals(x, game, StringComparison.OrdinalIgnoreCase));
        return i < 0 ? new List<string>() : parts.Skip(i + 1).ToList();
    }

    [RelayCommand]
    private async System.Threading.Tasks.Task SendShareToFriend(string? friend)
    {
        if (string.IsNullOrEmpty(friend) || _sharePayloadFactory == null || SendHiddenMessage == null || IsShareBusy) return;
        IsShareBusy = true;
        try
        {
            ShareStatus = "Preparing…";
            var payload = await _sharePayloadFactory();
            await SendHiddenMessage(friend, Services.ModShareService.Encode(payload));
            ShareStatus = payload.IsTorrent
                ? $"✓ Sent to {friend}. Keep the launcher open while they download."
                : $"✓ Sent to {friend}.";
        }
        catch (Exception ex) { ShareStatus = "Share failed: " + ex.Message; }
        finally { IsShareBusy = false; }
    }

    [RelayCommand] private void CloseSharePicker() => IsSharePickerOpen = false;

    /// <summary>Saves the repo icon (e.g. Toad.png) beside the downloaded mod so the Installed list shows the same image.</summary>
    private static async System.Threading.Tasks.Task SaveSwitchModIconAsync(GameModEntry mod, string gameFolder)
    {
        if (string.IsNullOrEmpty(mod.IconUrl) || mod.InstallFolders.Count == 0) return;
        try
        {
            string root = DownloadPathResolver.ResolveRoot(AppSettingsService.Load().Downloads.RootFolder);
            string dir = DownloadPathResolver.Resolve(root, "Switch", DownloadPathResolver.CategoryMod,
                new[] { gameFolder }.Concat(mod.InstallFolders).ToArray());
            string file = Path.Combine(dir, mod.InstallFolders[^1] + ".png");
            if (File.Exists(file)) return;
            using var http = new System.Net.Http.HttpClient { Timeout = TimeSpan.FromSeconds(30) };
            var bytes = await http.GetByteArrayAsync(mod.IconUrl);
            Directory.CreateDirectory(dir);
            await File.WriteAllBytesAsync(file, bytes);
        }
        catch { /* icon is optional */ }
    }

    [RelayCommand]
    private async System.Threading.Tasks.Task OpenModUrl(GameModEntry? mod)
    {
        if (mod == null || !Uri.TryCreate(mod.Url, UriKind.Absolute, out var u) ||
            (u.Scheme != Uri.UriSchemeHttp && u.Scheme != Uri.UriSchemeHttps)) return;

        if (mod.IsSwitchRepoMod && Services.SwitchModRepoService.IsModArchive(u.AbsolutePath))
        {
            string file = mod.Name + System.IO.Path.GetExtension(u.AbsolutePath);
            string gameFolder = PlatformHelper.StripSpecialSymbols(Title);
            Services.DownloadManagerService.Instance.Add(u.AbsoluteUri, file, Services.DownloadPathResolver.CategoryMod, "Switch",
                game: Title, autoExtract: false, subfolders: new[] { gameFolder }.Concat(mod.InstallFolders).ToArray());
            ModsStatus = $"⬇ Downloading {file} to Roms/Nintendo - Switch/Mods/{string.Join("/", new[] { gameFolder }.Concat(mod.InstallFolders))} — see Downloads.";
            _ = SaveSwitchModIconAsync(mod, gameFolder);
            return;
        }

        // GitHub releases: grab the latest asset with our downloader instead of browsing.
        if (GameModsService.ParseGitHubReleaseUrl(u.AbsoluteUri) is { } gh)
        {
            ModsStatus = $"Checking latest release of {gh.Owner}/{gh.Repo}…";
            var latest = await GameModsService.GetLatestReleaseAssetAsync(gh.Owner, gh.Repo);
            if (latest is { Asset: { } asset })
            {
                string platform = string.IsNullOrWhiteSpace(Platform) ? "PC" : Platform;
                Services.DownloadManagerService.Instance.Add(asset.Url, asset.Name, Services.DownloadPathResolver.CategoryMod, platform, game: Title);
                ModsStatus = $"⬇ Downloading {asset.Name} ({latest.Value.Tag}) — see Downloads.";
                return;
            }
            ModsStatus = "No downloadable release asset found — opening the page.";
        }

        if (OnOpenUrlInBrowser != null) { IsModBrowserOpen = false; OnOpenUrlInBrowser(Platform, Title, u.AbsoluteUri); return; }
        try { System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo { FileName = u.AbsoluteUri, UseShellExecute = true }); }
        catch { /* best-effort */ }
    }

    // ── PS2 Recomp (native PC build via ps2-native-recomp) ─────────────────────
    [ObservableProperty] private bool   _isPs2;
    [ObservableProperty] private bool   _isRecompBuilding;
    [ObservableProperty] private bool   _hasRecompBuild;
    [ObservableProperty] private string _recompStatus = "";
    [ObservableProperty] private double _recompProgress;
    [ObservableProperty] private bool   _showRecompDefaultPrompt;
    [ObservableProperty] private bool   _recompIsDefault;
    [ObservableProperty] private int    _recompScaleIndex;      // 0 = 1x, 1 = 2x, 2 = 3x
    [ObservableProperty] private bool   _recompWidescreen;
    private bool _loadingRecompSettings;
    public string RecompDefaultButtonText => RecompIsDefault ? "Use emulator by default" : "Use PC version by default";
    partial void OnRecompIsDefaultChanged(bool value) => OnPropertyChanged(nameof(RecompDefaultButtonText));
    partial void OnRecompScaleIndexChanged(int value) => SaveRecompQuickSettings();
    partial void OnRecompWidescreenChanged(bool value) => SaveRecompQuickSettings();

    private void SaveRecompQuickSettings()
    {
        if (_loadingRecompSettings) return;
        var iso = ResolveIsoPath();
        if (iso == null) return;
        Ps2RecompService.SaveSettings(iso, new Ps2RecompSettings
        {
            Scale = Math.Clamp(RecompScaleIndex, 0, 2) + 1,
            Widescreen = RecompWidescreen,
        });
    }

    private void SetRecompDefault(bool value)
    {
        var saved = GameSettingsService.Load(Title);
        saved.GameTitle = Title;
        saved.PreferRecomp = value;
        GameSettingsService.Save(saved);
        RecompIsDefault = value;
        ShowRecompDefaultPrompt = false;
        RecompStatus = value ? "✓  Play now launches the PC version." : "✓  Play launches the emulator.";
    }

    [RelayCommand] private void SetRecompDefaultYes() => SetRecompDefault(true);
    [RelayCommand] private void SetRecompDefaultNo()  => SetRecompDefault(false);
    [RelayCommand] private void ToggleRecompDefault() => SetRecompDefault(!RecompIsDefault);
    private System.Threading.CancellationTokenSource? _recompCts;
    public bool CanBuildRecomp => !IsRecompBuilding;
    public string RecompButtonText => HasRecompBuild ? "🔁  Rebuild PC version" : "⚙  Recomp → PC version (.exe)";
    partial void OnIsRecompBuildingChanged(bool value) => OnPropertyChanged(nameof(CanBuildRecomp));
    partial void OnHasRecompBuildChanged(bool value)   => OnPropertyChanged(nameof(RecompButtonText));

    private void RefreshPs2Recomp()
    {
        IsPs2          = string.Equals(Platform, "PS2", StringComparison.OrdinalIgnoreCase);
        var isoPath = ResolveIsoPath();
        HasRecompBuild = IsPs2 && Ps2RecompService.GetBuilt(isoPath) != null;
        RefreshRomConvert();
        if (HasRecompBuild && isoPath != null)
        {
            _loadingRecompSettings = true;
            var qs = Ps2RecompService.LoadSettings(isoPath);
            RecompScaleIndex  = Math.Clamp(qs.Scale, 1, 3) - 1;
            RecompWidescreen  = qs.Widescreen;
            _loadingRecompSettings = false;
            RecompIsDefault = GameSettingsService.Load(Title).PreferRecomp != false;
        }
        if (!IsRecompBuilding && !ShowRecompDefaultPrompt)
            RecompStatus = !HasRecompBuild ? ""
                : RecompIsDefault ? "✓  PC version ready — Play launches it." : "✓  PC version ready — Play launches the emulator.";
    }

    private string? ResolveIsoPath()
    {
        var saved = GameSettingsService.Load(Title);
        if (!string.IsNullOrEmpty(saved.RomPath) && File.Exists(saved.RomPath)) return saved.RomPath;
        if (_driveInstances.Count > 0)
        {
            int idx = Math.Clamp(SelectedDriveIndex, 0, _driveInstances.Count - 1);
            var p = _driveInstances[idx].ExecutablePath;
            if (!string.IsNullOrEmpty(p) && File.Exists(p)) return p;
        }
        return null;
    }

    [RelayCommand]
    private async System.Threading.Tasks.Task BuildRecompAsync()
    {
        if (IsRecompBuilding) return;
        var iso = ResolveIsoPath();
        if (iso == null) { RecompStatus = "⛔  No PS2 disc image found for this game."; return; }
        if (!Ps2RecompService.IsSupported) { RecompStatus = "⛔  PS2 Recomp is only supported on Windows."; return; }

        IsRecompBuilding = true;
        RecompStatus = "⏳  Starting…";
        RecompProgress = 0;
        ShowRecompDefaultPrompt = false;
        _recompCts = new System.Threading.CancellationTokenSource();
        string title = Title;
        var ui = Avalonia.Threading.Dispatcher.UIThread;
        var err = await System.Threading.Tasks.Task.Run(() => Ps2RecompService.BuildAsync(
            iso, line => ui.Post(() => RecompStatus = "⏳  " + line),
            pct => ui.Post(() => RecompProgress = pct), _recompCts.Token));
        IsRecompBuilding = false;
        _recompCts = null;
        if (title != Title) return;
        if (err != null) { RecompStatus = "⛔  " + err; HasRecompBuild = Ps2RecompService.GetBuilt(iso) != null; }
        else
        {
            RecompProgress = 100;
            ShowRecompDefaultPrompt = true;
            RefreshPs2Recomp();
            RecompStatus = "✅  Recomp finished. Launch the PC version by default?";
        }
    }

    [RelayCommand] private void CancelRecomp() => _recompCts?.Cancel();

    // ── ROM format conversion (PS1/PS2: CHD ⇄ ISO via chdman) ──────────────────
    [ObservableProperty] private bool   _canConvertRom;
    [ObservableProperty] private bool   _isConvertingRom;
    [ObservableProperty] private string _romConvertStatus = "";
    [ObservableProperty] private string _romConvertButtonText = "";
    public bool CanStartRomConvert => !IsConvertingRom;
    private System.Threading.CancellationTokenSource? _convertCts;
    partial void OnIsConvertingRomChanged(bool value) => OnPropertyChanged(nameof(CanStartRomConvert));

    private bool IsPs1Platform => string.Equals(Platform, "PS1", StringComparison.OrdinalIgnoreCase);

    private void RefreshRomConvert()
    {
        var rom = ResolveIsoPath();
        bool supported = IsPs2 || IsPs1Platform;
        CanConvertRom = supported && rom != null
            && (RomConvertService.IsChd(rom) || RomConvertService.IsIso(rom)
                || rom.EndsWith(".cue", StringComparison.OrdinalIgnoreCase));
        RomConvertButtonText = rom != null && RomConvertService.IsChd(rom)
            ? (IsPs1Platform ? "CHD → BIN/CUE" : "CHD → ISO") : "ISO → CHD";
        if (!IsConvertingRom) RomConvertStatus = "";
    }

    [RelayCommand]
    private async System.Threading.Tasks.Task ConvertRomAsync()
    {
        if (IsConvertingRom) return;
        var rom = ResolveIsoPath();
        if (rom == null) return;
        IsConvertingRom = true;
        RomConvertStatus = "⏳  Starting…";
        _convertCts = new System.Threading.CancellationTokenSource();
        var ui = Avalonia.Threading.Dispatcher.UIThread;
        Action<string> log = line => ui.Post(() => RomConvertStatus = "⏳  " + line);
        bool ps1 = IsPs1Platform;
        string? output = null, error = null;
        try
        {
            (output, error) = await System.Threading.Tasks.Task.Run(() => RomConvertService.IsChd(rom)
                ? RomConvertService.ChdToIsoAsync(rom, System.IO.Path.GetDirectoryName(rom)!, ps1, log, _convertCts.Token)
                : RomConvertService.ToChdAsync(rom, ps1, log, _convertCts.Token));
        }
        catch (OperationCanceledException) { error = "Cancelled."; }
        catch (Exception ex) { error = ex.Message; }
        IsConvertingRom = false;
        _convertCts = null;
        RomConvertStatus = error != null ? "⛔  " + error
            : $"✓  Created {System.IO.Path.GetFileName(output)} next to the original. The original was kept; choose it under ROM File to use it.";
        if (output != null && !AvailableRomPaths.Contains(output)) AvailableRomPaths.Add(output);
    }

    [RelayCommand] private void CancelRomConvert() => _convertCts?.Cancel();

    // ── Settings panel ────────────────────────────────────────────────────────
    /// <summary>True when the settings overlay is visible.</summary>
    [ObservableProperty] private bool _showSettings;

    // ── Game Settings tabs (0 Game, 1 Before, 2 During, 3 After, 4 Online) ──
    [ObservableProperty] private int _settingsTab;
    public bool IsSettingsTabGame   => SettingsTab == 0;
    public bool IsSettingsTabBefore => SettingsTab == 1;
    public bool IsSettingsTabDuring => SettingsTab == 2;
    public bool IsSettingsTabAfter  => SettingsTab == 3;
    public bool ShowOnlineSection => SettingsTab == 4 && !IsRom;
    public bool ShowRomOnlineSection => SettingsTab == 4 && IsRom;
    public string RomOnlineText => EmulatorLanService.IsSupported(SelectedRomEmulatorPath())
        ? "Online play uses the Game.OS virtual LAN. When you host or join a room for this game, the emulator's network adapter is set to the virtual LAN before it launches. No relay, no extra setup."
        : "This emulator has no LAN adapter setting Game.OS can change yet (Ryujinx and Yuzu-family emulators are set automatically). Start or join a room, then pick the Game.OS virtual adapter in the emulator's network settings.";
    public bool RomLanSupported => EmulatorLanService.IsSupported(SelectedRomEmulatorPath());
    [ObservableProperty] private bool _romLanMode;
    [ObservableProperty] private string _romLanStatus = "";
    private bool _romLanLoading;
    public void RefreshRomOnline()
    {
        _romLanLoading = true;
        RomLanMode = RomLanSupported && EmulatorLanService.IsLanModeOn(SelectedRomEmulatorPath());
        _romLanLoading = false;
        OnPropertyChanged(nameof(RomLanSupported));
    }
    partial void OnRomLanModeChanged(bool value)
    {
        if (_romLanLoading || !RomLanSupported) return;
        RomLanStatus = EmulatorLanService.TrySetLanMode(SelectedRomEmulatorPath(), value, out var err)
            ? (value ? "LAN mode on — the emulator will look for games on the virtual LAN." : "LAN mode off.")
            : err;
    }
    [RelayCommand]
    private void OpenRomEmulatorConfig()
    {
        var f = EmulatorLanService.ConfigFolder(SelectedRomEmulatorPath());
        if (string.IsNullOrEmpty(f) || !Directory.Exists(f)) { RomLanStatus = "Emulator config folder not found yet — run the emulator once."; return; }
        try { System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(f) { UseShellExecute = true }); }
        catch (Exception ex) { RomLanStatus = ex.Message; }
    }
    private string SelectedRomEmulatorPath()
    {
        var saved = GameSettingsService.Load(Title);
        var e = string.IsNullOrWhiteSpace(saved.PreferredEmulatorName)
            ? EmulatorSettingsService.Load(Platform)
            : EmulatorSettingsService.LoadByName(Platform, saved.PreferredEmulatorName);
        return e.EmulatorPath ?? "";
    }
    public string SettingsTabTitle => SettingsTab switch
    {
        0 => "Game · launch file, files and folders",
        1 => "Before launch · runs before the game starts",
        2 => "During launch · runs alongside the game",
        3 => "After launch · runs when the game exits",
        _ => IsRom ? "Online · virtual LAN for emulators" : "Online · servers, other services and split screen",
    };
    partial void OnSettingsTabChanged(int value)
    {
        OnPropertyChanged(nameof(IsSettingsTabGame));
        OnPropertyChanged(nameof(IsSettingsTabBefore));
        OnPropertyChanged(nameof(IsSettingsTabDuring));
        OnPropertyChanged(nameof(IsSettingsTabAfter));
        OnPropertyChanged(nameof(ShowOnlineSection));
        OnPropertyChanged(nameof(ShowRomOnlineSection));
        OnPropertyChanged(nameof(RomOnlineText));
        if (value == 4 && IsRom) RefreshRomOnline();
        OnPropertyChanged(nameof(SettingsTabTitle));
    }
    [RelayCommand]
    private void SelectSettingsTab(string? tab)
    {
        if (int.TryParse(tab, out var t)) SettingsTab = Math.Clamp(t, 0, 4);
    }
    public void StepSettingsTab(int delta) => SettingsTab = (SettingsTab + delta + 5) % 5;

    /// <summary>Custom .exe or .bat path saved for this game (overrides auto-detected).</summary>
    [ObservableProperty] private string _settingsExePath = "";

    /// <summary>Command-line arguments for the selected executable.</summary>
    [ObservableProperty] private string _settingsExeArgs = "";

    /// <summary>ROM file path used when launching via an emulator (for non-PC platforms).</summary>
    [ObservableProperty] private string _settingsRomPath = "";

    /// <summary>True when this game is a ROM (non-PC) and shows the Rom Select field.</summary>
    [ObservableProperty] private bool _isRom;

    // ── Exe / ROM file pickers (populated when the settings panel opens) ─────
    /// <summary>Detected .exe/.bat files in the game folder — shown as a ComboBox dropdown.</summary>
    public ObservableCollection<string> AvailableExePaths { get; } = new();
    /// <summary>Known ROM files for this game (main path + additional paths) — shown as a ComboBox.</summary>
    public ObservableCollection<string> AvailableRomPaths { get; } = new();

    // ── Emulator picker (for ROM games with multiple emulators configured) ───
    /// <summary>Named emulators configured for this game's platform.</summary>
    public ObservableCollection<string> AvailableEmulators { get; } = new();
    /// <summary>True when more than one emulator is configured for this platform.</summary>
    [ObservableProperty] private bool _hasMultipleEmulators;
    /// <summary>Name of the emulator the user has selected for this game.</summary>
    [ObservableProperty] private string _selectedEmulatorName = "";

    /// <summary>Path typed by the user when adding a new pre-launch entry.</summary>
    [ObservableProperty] private string _newPreLaunchPath        = "";
    [ObservableProperty] private string _newPreLaunchArgs        = "";
    [ObservableProperty] private string _newPreLaunchLabel       = "";
    [ObservableProperty] private bool   _newPreLaunchWaitForReady = false;

    /// <summary>Path typed by the user when adding a new during-launch entry.</summary>
    [ObservableProperty] private string _newDuringLaunchPath  = "";
    [ObservableProperty] private string _newDuringLaunchArgs  = "";
    [ObservableProperty] private string _newDuringLaunchLabel = "";

    /// <summary>Path typed by the user when adding a new post-launch entry.</summary>
    [ObservableProperty] private string _newPostLaunchPath  = "";
    [ObservableProperty] private string _newPostLaunchArgs  = "";
    [ObservableProperty] private string _newPostLaunchLabel = "";

    // ── Online settings: saved servers, other services (PeerParty), split screen ──
    public ObservableCollection<GameServerEntry> ServerEntries { get; } = new();
    [ObservableProperty] private bool   _isServerEditorOpen;
    [ObservableProperty] private string _serverEditName = "";
    [ObservableProperty] private string _serverEditFile = "";
    [ObservableProperty] private string _serverEditArgs = "";
    [ObservableProperty] private string _serverEditPort = "";
    private string? _editingServerId;
    [ObservableProperty] private bool   _otherServicesEnabled;
    [ObservableProperty] private bool   _splitEnabled;
    [ObservableProperty] private int    _splitPlayers = 2;
    [ObservableProperty] private string _splitLayout = "horizontal";
    [ObservableProperty] private int    _splitMonitor = 1;
    [ObservableProperty] private bool   _splitNoKbm;
    [ObservableProperty] private string _splitInput1 = "auto";
    [ObservableProperty] private string _splitInput2 = "auto";
    [ObservableProperty] private string _splitInput3 = "auto";
    [ObservableProperty] private string _splitInput4 = "auto";
    public int[] SplitPlayerChoices { get; } = { 2, 3, 4 };
    public int[] SplitMonitorChoices { get; } = { 1, 2, 3, 4 };
    public string[] SplitLayoutChoices => PeerPartyService.Layouts;
    public string[] SplitInputChoices => PeerPartyService.InputKinds;
    public bool ShowSplitInput3 => SplitPlayers >= 3;
    public bool ShowSplitInput4 => SplitPlayers >= 4;
    partial void OnSplitPlayersChanged(int value)
    {
        OnPropertyChanged(nameof(ShowSplitInput3));
        OnPropertyChanged(nameof(ShowSplitInput4));
    }
    [ObservableProperty] private string _splitProfile2 = "Guest";
    [ObservableProperty] private string _splitProfile3 = "Guest";
    [ObservableProperty] private string _splitProfile4 = "Guest";
    public ObservableCollection<string> SplitProfileChoices { get; } = new();
    [ObservableProperty] private bool   _officialServers;
    [ObservableProperty] private string _gameKey = "";
    [ObservableProperty] private string _splitStagger = "";
    [ObservableProperty] private bool   _splitNoSync;
    [ObservableProperty] private int    _splitRenderScale;
    [ObservableProperty] private bool   _splitNoUpscale;
    [ObservableProperty] private string _splitFps = "";
    [ObservableProperty] private bool   _splitNoVramBudget;
    [ObservableProperty] private bool   _splitNoCpuBalance;
    [ObservableProperty] private bool   _splitSharedSaves;
    public string[] SplitFpsChoices { get; } = { "", "1/2", "1/3", "30", "60", "120" };
    public string[] SplitStaggerChoices { get; } = { "", "0", "5", "10", "20" };
    public int[] SplitRenderScaleChoices { get; } = { 0, 50, 75, 90 };
    public ObservableCollection<OnlineLayerRow> LayerRows { get; } = new();
    public bool PeerPartyAvailable => PeerPartyService.IsAvailable;

    /// <summary>Status message shown at the bottom of the settings panel.</summary>
    [ObservableProperty] private string _settingsStatus = "";

    public ObservableCollection<LaunchEntry> PreLaunchEntries    { get; } = new();
    public ObservableCollection<LaunchEntry> DuringLaunchEntries { get; } = new();
    public ObservableCollection<LaunchEntry> PostLaunchEntries   { get; } = new();


    /// <summary>Opens the settings panel and loads any saved settings for the current game.</summary>
    private void OpenSettings()
    {
        var saved = GameSettingsService.Load(Title);

        // Apply saved exe path (prefer saved > auto-detected)
        SettingsExePath = saved.ExePath ?? "";
        SettingsExeArgs = saved.ExeArgs ?? "";
        SettingsRomPath = saved.RomPath ?? "";

        // If no saved exe path but we have a detected one, pre-fill it
        if (string.IsNullOrEmpty(SettingsExePath) && _driveInstances.Count > 0)
        {
            int idx = System.Math.Clamp(SelectedDriveIndex, 0, _driveInstances.Count - 1);
            SettingsExePath = _driveInstances[idx].ExecutablePath ?? "";
        }

        // ── Populate exe dropdown with detected executables in the game folder ──
        AvailableExePaths.Clear();
        const int MaxExeFileSearchResults = 50;
        if (!string.IsNullOrEmpty(SettingsExePath))
            AvailableExePaths.Add(SettingsExePath);
        if (_driveInstances.Count > 0)
        {
            // Search all drive instances, not just the first one
            foreach (var driveInst in _driveInstances)
            {
                var folderPath = driveInst.FolderPath;
                if (string.IsNullOrEmpty(folderPath) || !System.IO.Directory.Exists(folderPath))
                    continue;
                try
                {
                    // Phase 1: scan top-level directory first (fast)
                    var topLevel = System.IO.Directory
                        .EnumerateFiles(folderPath, "*.exe", System.IO.SearchOption.TopDirectoryOnly)
                        .Concat(System.IO.Directory.EnumerateFiles(folderPath, "*.bat",
                            System.IO.SearchOption.TopDirectoryOnly));

                    // Phase 2: scan one level of subdirectories (common for Steam/Rockstar launchers)
                    var oneLevelDeep = System.IO.Directory
                        .EnumerateDirectories(folderPath, "*", System.IO.SearchOption.TopDirectoryOnly)
                        .SelectMany(sub =>
                        {
                            try
                            {
                                return System.IO.Directory
                                    .EnumerateFiles(sub, "*.exe", System.IO.SearchOption.TopDirectoryOnly)
                                    .Concat(System.IO.Directory.EnumerateFiles(sub, "*.bat",
                                        System.IO.SearchOption.TopDirectoryOnly));
                            }
                            catch { return System.Linq.Enumerable.Empty<string>(); }
                        });

                    var exeFiles = topLevel
                        .Concat(oneLevelDeep)
                        .Where(f =>
                        {
                            string fname = System.IO.Path.GetFileNameWithoutExtension(f)
                                               .ToLowerInvariant();
                            return !fname.Contains("unins") &&
                                   !fname.Contains("setup") &&
                                   !fname.StartsWith("vc_") &&
                                   !fname.Contains("vcredist") &&
                                   !fname.Contains("directx") &&
                                   !fname.Contains("dxsetup") &&
                                   !fname.Contains("dotnet") &&
                                   !fname.Contains("uninst") &&
                                   !fname.Contains("install") &&
                                   !fname.Contains("redist") &&
                                   !fname.Contains("crashreport") &&
                                   !fname.Contains("crashpad") &&
                                   !fname.Contains("cef_") &&
                                   !fname.EndsWith("_reg");
                        });

                    foreach (var exe in exeFiles.Take(MaxExeFileSearchResults))
                    {
                        if (!AvailableExePaths.Contains(exe))
                            AvailableExePaths.Add(exe);
                    }
                }
                catch { /* skip inaccessible folders */ }
            }
        }

        // ── Populate ROM dropdown with known ROM paths ──────────────────────
        AvailableRomPaths.Clear();
        if (!string.IsNullOrEmpty(SettingsRomPath))
            AvailableRomPaths.Add(SettingsRomPath);
        if (_driveInstances.Count > 0 && !string.IsNullOrEmpty(_driveInstances[0].ExecutablePath))
        {
            string mainRomPath = _driveInstances[0].ExecutablePath;
            if (!AvailableRomPaths.Contains(mainRomPath))
                AvailableRomPaths.Add(mainRomPath);
        }
        // Add multi-disk / multi-region paths from the ROM scanner
        if (_currentLocalRom?.AdditionalPaths != null)
        {
            foreach (var p in _currentLocalRom.AdditionalPaths)
                if (!string.IsNullOrEmpty(p) && !AvailableRomPaths.Contains(p))
                    AvailableRomPaths.Add(p);
        }

        // ── Populate emulator dropdown ──────────────────────────────────────
        AvailableEmulators.Clear();
        if (IsRom)
        {
            var emulators = Services.EmulatorSettingsService.LoadAll(Platform);
            foreach (var e in emulators.Where(e => !string.IsNullOrEmpty(e.EmulatorPath)))
            {
                string label = string.IsNullOrWhiteSpace(e.EmulatorName)
                    ? System.IO.Path.GetFileNameWithoutExtension(e.EmulatorPath)
                    : e.EmulatorName;
                if (!AvailableEmulators.Contains(label))
                    AvailableEmulators.Add(label);
            }
            HasMultipleEmulators = AvailableEmulators.Count > 1;
            SelectedEmulatorName = saved.PreferredEmulatorName ?? (AvailableEmulators.Count > 0 ? AvailableEmulators[0] : "");
        }
        else
        {
            HasMultipleEmulators = false;
            SelectedEmulatorName = "";
        }

        PreLaunchEntries.Clear();
        foreach (var e in saved.PreLaunch)
            PreLaunchEntries.Add(e);

        DuringLaunchEntries.Clear();
        foreach (var e in saved.DuringLaunch)
            DuringLaunchEntries.Add(e);

        PostLaunchEntries.Clear();
        foreach (var e in saved.PostLaunch)
            PostLaunchEntries.Add(e);

        // ── Online settings ──────────────────────────────────────────────────
        ServerEntries.Clear();
        foreach (var e in saved.Servers) ServerEntries.Add(e);
        IsServerEditorOpen    = false;
        OtherServicesEnabled  = saved.OtherServices;
        SplitEnabled          = saved.SplitScreen.Enabled;
        SplitPlayers          = Math.Clamp(saved.SplitScreen.Players, 2, 4);
        SplitLayout           = saved.SplitScreen.Layout;
        SplitMonitor          = Math.Max(1, saved.SplitScreen.Monitor);
        SplitNoKbm            = saved.SplitScreen.NoKbm;
        var sp = saved.SplitScreen;
        if (!PlayTogetherActive) { PlayTogetherStatus = ""; _ = LoadPlayTogetherFriendsAsync(); }
        SplitProfileChoices.Clear();
        SplitProfileChoices.Add("Guest");
        try
        {
            foreach (var a in new SessionCacheService().GetSavedAccounts())
                if (!string.Equals(a.Username, StoreAccountsService.CurrentUser, StringComparison.OrdinalIgnoreCase)) SplitProfileChoices.Add(a.Username);
        }
        catch { }
        string Prof(int i) { string p = i < sp.Profiles.Count ? sp.Profiles[i] : ""; return string.IsNullOrWhiteSpace(p) || !SplitProfileChoices.Contains(p) ? "Guest" : p; }
        SplitProfile2 = Prof(0); SplitProfile3 = Prof(1); SplitProfile4 = Prof(2);
        OfficialServers = saved.OfficialServers; GameKey = saved.GameKey ?? "";
        SplitStagger = sp.Stagger ?? ""; SplitNoSync = sp.NoSync; SplitRenderScale = sp.RenderScale; SplitNoUpscale = sp.NoUpscale;
        SplitFps = sp.Fps ?? ""; SplitNoVramBudget = sp.NoVramBudget; SplitNoCpuBalance = sp.NoCpuBalance; SplitSharedSaves = sp.SharedSaves;
        LayerRows.Clear();
        foreach (var l in PeerPartyService.Layers) LayerRows.Add(new OnlineLayerRow(l, !saved.SkipLayers.Contains(l)));
        string Input(int i) => i < saved.SplitScreen.Inputs.Count ? saved.SplitScreen.Inputs[i] : "auto";
        SplitInput1 = Input(0); SplitInput2 = Input(1); SplitInput3 = Input(2); SplitInput4 = Input(3);

        NewPreLaunchPath         = "";
        NewPreLaunchArgs         = "";
        NewPreLaunchLabel        = "";
        NewPreLaunchWaitForReady = false;
        NewDuringLaunchPath  = "";
        NewDuringLaunchArgs  = "";
        NewDuringLaunchLabel = "";
        NewPostLaunchPath   = "";
        NewPostLaunchArgs   = "";
        NewPostLaunchLabel  = "";
        SettingsStatus      = "";
        SettingsTab         = 0;
        ShowSettings        = true;
    }

    [RelayCommand]
    private void SaveSettings()
    {
        var settings = new GameSettings
        {
            GameTitle              = Title,
            ExePath                = string.IsNullOrWhiteSpace(SettingsExePath) ? null : SettingsExePath.Trim(),
            ExeArgs                = string.IsNullOrWhiteSpace(SettingsExeArgs)  ? null : SettingsExeArgs.Trim(),
            RomPath                = string.IsNullOrWhiteSpace(SettingsRomPath)  ? null : SettingsRomPath.Trim(),
            PreferredEmulatorName  = string.IsNullOrWhiteSpace(SelectedEmulatorName) ? null : SelectedEmulatorName.Trim(),
            PreLaunch              = PreLaunchEntries.ToList(),
            DuringLaunch           = DuringLaunchEntries.ToList(),
            PostLaunch             = PostLaunchEntries.ToList(),
            Servers                = ServerEntries.ToList(),
            OtherServices          = OtherServicesEnabled,
            OfficialServers        = OfficialServers,
            GameKey                = GameKey?.Trim() ?? "",
            SkipLayers             = LayerRows.Where(r => !r.On).Select(r => r.Id).ToList(),
            SplitScreen            = new SplitScreenSettings
            {
                Enabled = SplitEnabled, Players = SplitPlayers, Layout = SplitLayout, Monitor = SplitMonitor, NoKbm = SplitNoKbm,
                Inputs = new List<string> { SplitInput1, SplitInput2, SplitInput3, SplitInput4 },
                Profiles = new List<string> { SplitProfile2 == "Guest" ? "" : SplitProfile2, SplitProfile3 == "Guest" ? "" : SplitProfile3, SplitProfile4 == "Guest" ? "" : SplitProfile4 },
                Stagger = SplitStagger ?? "", NoSync = SplitNoSync, RenderScale = SplitRenderScale, NoUpscale = SplitNoUpscale,
                Fps = SplitFps ?? "", NoVramBudget = SplitNoVramBudget, NoCpuBalance = SplitNoCpuBalance, SharedSaves = SplitSharedSaves,
            },
        };
        GameSettingsService.Save(settings);
        SettingsStatus = "✓  Settings saved.";
    }

    [RelayCommand]
    private void CloseSettings()
    {
        ShowSettings   = false;
        SettingsStatus = "";
    }

    [RelayCommand]
    private void AddPreLaunch()
    {
        if (string.IsNullOrWhiteSpace(NewPreLaunchPath)) return;
        PreLaunchEntries.Add(new LaunchEntry
        {
            Label        = string.IsNullOrWhiteSpace(NewPreLaunchLabel)
                               ? System.IO.Path.GetFileName(NewPreLaunchPath.Trim())
                               : NewPreLaunchLabel.Trim(),
            Path         = NewPreLaunchPath.Trim(),
            Arguments    = string.IsNullOrWhiteSpace(NewPreLaunchArgs) ? null : NewPreLaunchArgs.Trim(),
            WaitForReady = NewPreLaunchWaitForReady,
        });
        NewPreLaunchPath         = "";
        NewPreLaunchArgs         = "";
        NewPreLaunchLabel        = "";
        NewPreLaunchWaitForReady = false;
    }

    [RelayCommand]
    private void RemovePreLaunch(LaunchEntry? entry)
    {
        if (entry != null) PreLaunchEntries.Remove(entry);
    }

    [RelayCommand]
    private void AddDuringLaunch()
    {
        if (string.IsNullOrWhiteSpace(NewDuringLaunchPath)) return;
        DuringLaunchEntries.Add(new LaunchEntry
        {
            Label     = string.IsNullOrWhiteSpace(NewDuringLaunchLabel)
                            ? System.IO.Path.GetFileName(NewDuringLaunchPath.Trim())
                            : NewDuringLaunchLabel.Trim(),
            Path      = NewDuringLaunchPath.Trim(),
            Arguments = string.IsNullOrWhiteSpace(NewDuringLaunchArgs) ? null : NewDuringLaunchArgs.Trim(),
        });
        NewDuringLaunchPath  = "";
        NewDuringLaunchArgs  = "";
        NewDuringLaunchLabel = "";
    }

    [RelayCommand]
    private void RemoveDuringLaunch(LaunchEntry? entry)
    {
        if (entry != null) DuringLaunchEntries.Remove(entry);
    }

    [RelayCommand]
    private void AddPostLaunch()
    {
        if (string.IsNullOrWhiteSpace(NewPostLaunchPath)) return;
        PostLaunchEntries.Add(new LaunchEntry
        {
            Label     = string.IsNullOrWhiteSpace(NewPostLaunchLabel)
                            ? System.IO.Path.GetFileName(NewPostLaunchPath.Trim())
                            : NewPostLaunchLabel.Trim(),
            Path      = NewPostLaunchPath.Trim(),
            Arguments = string.IsNullOrWhiteSpace(NewPostLaunchArgs) ? null : NewPostLaunchArgs.Trim(),
        });
        NewPostLaunchPath  = "";
        NewPostLaunchArgs  = "";
        NewPostLaunchLabel = "";
    }

    [RelayCommand]
    private void RemovePostLaunch(LaunchEntry? entry)
    {
        if (entry != null) PostLaunchEntries.Remove(entry);
    }

    /// <summary>Opens the game folder in the system file manager.</summary>
    [RelayCommand]
    private void OpenGameFolder()
    {
        if (string.IsNullOrEmpty(ActiveDrivePath)) return;
        OpenWithSystem(ActiveDrivePath);
    }

    /// <summary>Deletes the game folder from disk after confirmation via SettingsStatus.</summary>
    [ObservableProperty] private bool _confirmDelete;

    [RelayCommand]
    private void RequestDeleteGame()
    {
        ConfirmDelete  = true;
        SettingsStatus = "⚠  Click 'Confirm Delete' to permanently remove the game folder.";
    }

    [RelayCommand]
    private void ConfirmDeleteGame()
    {
        if (string.IsNullOrEmpty(ActiveDrivePath)) return;

        // Safety guard: only allow deletion of directories whose name contains "Games"
        // or whose parent directory contains "Games" — prevents accidental deletion of
        // root drives, user home folders, or other system directories.
        var normalized = System.IO.Path.GetFullPath(ActiveDrivePath);
        bool looksLikeGameDir =
            normalized.Contains(System.IO.Path.DirectorySeparatorChar + "Games" + System.IO.Path.DirectorySeparatorChar,
                                 StringComparison.OrdinalIgnoreCase) ||
            normalized.Contains(System.IO.Path.DirectorySeparatorChar + "Roms" + System.IO.Path.DirectorySeparatorChar,
                                 StringComparison.OrdinalIgnoreCase);

        if (!looksLikeGameDir)
        {
            SettingsStatus = "⛔  Safety check failed: path does not appear to be inside a Games folder.";
            ConfirmDelete  = false;
            return;
        }

        try
        {
            if (Directory.Exists(normalized))
            {
                Directory.Delete(normalized, recursive: true);
                SettingsStatus  = "✓  Game folder deleted.";
                IsInstalled     = false;
                ActiveDrivePath = "";
            }
        }
        catch (Exception ex)
        {
            SettingsStatus = $"Delete failed: {ex.Message}";
        }
        finally
        {
            ConfirmDelete = false;
        }
    }

    [RelayCommand]
    private void CancelDelete()
    {
        ConfirmDelete  = false;
        SettingsStatus = "";
    }

    // ── Copy / Move ROM ───────────────────────────────────────────────────────
    /// <summary>True when the copy/move destination picker is visible.</summary>
    [ObservableProperty] private bool   _showCopyMovePicker;
    /// <summary>"Copy" or "Move" — set when picker is opened.</summary>
    [ObservableProperty] private string _copyMoveMode = "Copy";

    /// <summary>Available drives for ROM copy/move destination.</summary>
    public ObservableCollection<InstallDriveOption> CopyMoveDrives { get; } = new();

    [RelayCommand]
    private void CopyRom()
    {
        if (!IsRom) return;
        CopyMoveMode = "Copy";
        PopulateCopyMoveDrives();
        ShowCopyMovePicker = CopyMoveDrives.Count > 0;
        if (!ShowCopyMovePicker)
            SettingsStatus = "No drives with a Roms folder found.";
    }

    [RelayCommand]
    private void MoveRom()
    {
        if (!IsRom) return;
        CopyMoveMode = "Move";
        PopulateCopyMoveDrives();
        ShowCopyMovePicker = CopyMoveDrives.Count > 0;
        if (!ShowCopyMovePicker)
            SettingsStatus = "No drives with a Roms folder found.";
    }

    [RelayCommand]
    private void SelectCopyMoveDrive(InstallDriveOption? option)
    {
        if (option == null) return;
        ShowCopyMovePicker = false;

        if (_driveInstances.Count == 0) return;
        var entry0 = _driveInstances[0];
        string romSource = entry0.ExecutablePath ?? "";

        bool srcIsDir  = Directory.Exists(romSource);
        bool srcIsFile = System.IO.File.Exists(romSource);

        if (string.IsNullOrEmpty(romSource) || (!srcIsFile && !srcIsDir))
        {
            SettingsStatus = "ROM not found.";
            return;
        }

        if (srcIsDir)
        {
            // Folder-based ROM (e.g. PS3/PS4 TitleID directory): copy/move the whole folder.
            // Destination: Roms/{platformFolder}/Games/{FolderName}/
            string destFolder   = Services.RomPathHelper.ComputeFolderRomDestPath(romSource, option.DriveRoot, Platform);
            string destGamesDir = System.IO.Path.GetDirectoryName(destFolder) ?? System.IO.Path.Combine(option.DriveRoot, "Roms", Platform, "Games");
            try { Directory.CreateDirectory(destGamesDir); } catch { }
            _ = ExecuteCopyMoveFolderAsync(romSource, destFolder, CopyMoveMode == "Move");
        }
        else
        {
            // File-based ROM: preserve any subfolder between Games/ and the file so the
            // scanner can reconstruct the same title from the folder name.
            // e.g.  …/Roms/Sony - PlayStation 2/Games/Grand Theft Auto/gta_sa.iso
            //       → {dest}/Roms/Sony - PlayStation 2/Games/Grand Theft Auto/gta_sa.iso
            string destFile = Services.RomPathHelper.ComputeFileRomDestPath(
                romSource, entry0.FolderPath, option.DriveRoot, Platform);
            try { Directory.CreateDirectory(System.IO.Path.GetDirectoryName(destFile) ?? ""); } catch { }
            _ = ExecuteCopyMoveAsync(romSource, destFile, CopyMoveMode == "Move");
        }
    }

    [RelayCommand]
    private void CancelCopyMove() => ShowCopyMovePicker = false;

    private async System.Threading.Tasks.Task ExecuteCopyMoveAsync(string source, string dest, bool move)
    {
        SettingsStatus = move ? "Moving ROM…" : "Copying ROM…";
        try
        {
            await System.Threading.Tasks.Task.Run(() =>
            {
                if (move)
                    System.IO.File.Move(source, dest, overwrite: true);
                else
                    System.IO.File.Copy(source, dest, overwrite: true);
            });

            Avalonia.Threading.Dispatcher.UIThread.Post(() =>
            {
                SettingsStatus = move ? $"✓  ROM moved to {dest}" : $"✓  ROM copied to {dest}";
                if (move)
                {
                    // Update the displayed path to the new location
                    ActiveDrivePath = System.IO.Path.GetDirectoryName(dest) ?? ActiveDrivePath;
                    if (_driveInstances.Count > 0)
                    {
                        var entry = _driveInstances[0];
                        _driveInstances[0] = new LocalGameDriveEntry
                        {
                            DriveRoot      = System.IO.Path.GetPathRoot(dest) ?? entry.DriveRoot,
                            FolderPath     = System.IO.Path.GetDirectoryName(dest) ?? entry.FolderPath,
                            ExecutablePath = dest,
                            ExecutableType = entry.ExecutableType,
                        };
                    }
                }
            });
        }
        catch (Exception ex)
        {
            Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                SettingsStatus = $"Failed: {ex.Message}");
        }
    }

    /// <summary>
    /// Recursively copies or moves a ROM folder (e.g. a PS3/PS4 TitleID directory)
    /// to <paramref name="destFolder"/>, then updates the displayed drive path.
    /// </summary>
    private async System.Threading.Tasks.Task ExecuteCopyMoveFolderAsync(
        string sourceFolder, string destFolder, bool move)
    {
        SettingsStatus = move ? "Moving ROM…" : "Copying ROM…";
        try
        {
            await System.Threading.Tasks.Task.Run(() =>
            {
                if (move)
                {
                    // Directory.Move only works on the same volume; use copy+delete for cross-drive.
                    string? srcRoot  = System.IO.Path.GetPathRoot(sourceFolder);
                    string? destRoot = System.IO.Path.GetPathRoot(destFolder);
                    if (string.Equals(srcRoot, destRoot, StringComparison.OrdinalIgnoreCase))
                    {
                        if (Directory.Exists(destFolder))
                            Directory.Delete(destFolder, recursive: true);
                        Directory.Move(sourceFolder, destFolder);
                    }
                    else
                    {
                        CopyDirectoryRecursive(sourceFolder, destFolder);
                        Directory.Delete(sourceFolder, recursive: true);
                    }
                }
                else
                {
                    CopyDirectoryRecursive(sourceFolder, destFolder);
                }
            });

            Avalonia.Threading.Dispatcher.UIThread.Post(() =>
            {
                SettingsStatus = move
                    ? $"✓  ROM moved to {destFolder}"
                    : $"✓  ROM copied to {destFolder}";
                if (move && _driveInstances.Count > 0)
                {
                    var entry = _driveInstances[0];
                    _driveInstances[0] = new LocalGameDriveEntry
                    {
                        DriveRoot      = System.IO.Path.GetPathRoot(destFolder) ?? entry.DriveRoot,
                        FolderPath     = System.IO.Path.GetDirectoryName(destFolder) ?? entry.FolderPath,
                        ExecutablePath = destFolder,
                        ExecutableType = entry.ExecutableType,
                    };
                    ActiveDrivePath = _driveInstances[0].FolderPath;
                }
            });
        }
        catch (Exception ex)
        {
            Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                SettingsStatus = $"Failed: {ex.Message}");
        }
    }

    private static void CopyDirectoryRecursive(string source, string dest)
    {
        Directory.CreateDirectory(dest);
        foreach (var file in Directory.EnumerateFiles(source))
            System.IO.File.Copy(file, System.IO.Path.Combine(dest, System.IO.Path.GetFileName(file)), overwrite: true);
        foreach (var dir in Directory.EnumerateDirectories(source))
            CopyDirectoryRecursive(dir, System.IO.Path.Combine(dest, System.IO.Path.GetFileName(dir)));
    }

    private void PopulateCopyMoveDrives()
    {
        CopyMoveDrives.Clear();
        try
        {
            // Skip the drive the ROM is currently on
            string? currentRoot = _driveInstances.Count > 0
                ? System.IO.Path.GetPathRoot(_driveInstances[0].ExecutablePath ?? "") : null;

            // Use the actual platform folder name from the source ROM path so the displayed
            // destination matches the layout the scanner expects (e.g. "Sony - PlayStation 2").
            string romPath        = _driveInstances.Count > 0 ? (_driveInstances[0].ExecutablePath ?? "") : "";
            string platformFolder = Services.RomPathHelper.GetRomPlatformFolderName(romPath, Platform);

            foreach (var drive in DriveInfo.GetDrives().Where(d => d.IsReady))
            {
                try
                {
                    string romsPath  = System.IO.Path.Combine(drive.RootDirectory.FullName, "Roms", platformFolder, "Games");
                    string gamesPath = romsPath; // reuse InstallDriveOption.GamesFolderPath for display
                    bool   exists    = Directory.Exists(romsPath);
                    long   free      = drive.AvailableFreeSpace;
                    string freeLabel = free >= 1_073_741_824
                        ? $"{free / 1_073_741_824.0:F1} GB free"
                        : $"{free / 1_048_576.0:F0} MB free";

                    CopyMoveDrives.Add(new InstallDriveOption
                    {
                        DriveRoot       = drive.RootDirectory.FullName,
                        GamesFolderPath = gamesPath,
                        FreeSpaceLabel  = freeLabel,
                        GamesExists     = exists,
                    });
                }
                catch { }
            }
        }
        catch { }
    }

    /// <summary>
    /// Opens the trailer in-app (via the WebView overlay) for any valid http/https
    /// URL — including YouTube embeds and other web-hosted trailers (e.g. Triller).
    /// Falls back to the system browser only for unrecognised/non-web URLs.
    /// </summary>
    [RelayCommand]
    private void OpenTrailer()
    {
        if (string.IsNullOrEmpty(TrailerUrl)) return;

        // Any valid http/https URL can be played inside the WebView overlay
        if (TrailerIsWebUrl)
        {
            IsTrailerPlayerOpen = true;
            return;
        }

        // Fallback: non-web URL → open with shell (e.g. local file associations)
        try
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
            {
                FileName        = TrailerUrl,
                UseShellExecute = true
            });
        }
        catch (Exception ex) { DevLogService.Log($"[GameDetailViewModel] OpenTrailer failed for URL '{TrailerUrl}': {ex.GetType().Name}: {ex.Message}"); }
    }

    /// <summary>
    /// Opens the in-app VLC player with a user-selected local video file.
    /// The View code-behind must set <see cref="PlayLocalVideoRequested"/> to handle
    /// file picking and VLC playback.
    /// </summary>
    [RelayCommand]
    private void PlayLocalVideo()
    {
        PlayLocalVideoRequested?.Invoke();
    }

    /// <summary>Dismisses the in-app VLC local file player overlay.</summary>
    [RelayCommand]
    private void CloseVlcPlayer()
    {
        IsVlcPlayerOpen = false;
        VlcMediaPath    = "";
        if (HasViewerVideo) { IsCaptureMenuOpen = false; ViewerItem = null; }
    }

    /// <summary>Dismisses the in-app trailer player overlay.</summary>
    [RelayCommand]
    private void CloseTrailerPlayer() => IsTrailerPlayerOpen = false;

    /// <summary>
    /// Opens the trailer URL directly in the system's default browser.
    /// Useful as a fallback when the in-app WebView cannot play the video.
    /// </summary>
    [RelayCommand]
    private void OpenTrailerInBrowser()
    {
        if (string.IsNullOrEmpty(TrailerUrl)) return;
        try
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
            {
                FileName        = TrailerUrl,
                UseShellExecute = true,
            });
        }
        catch { /* best-effort */ }
    }

    /// <summary>Opens the Steam install page for this game via the Steam protocol URI.</summary>
    [RelayCommand]
    private void InstallViaSteam()
    {
        if (string.IsNullOrEmpty(SteamInstallUrl)) return;
        ShowInstallSourcePicker = false;
        try
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
            {
                FileName        = SteamInstallUrl,
                UseShellExecute = true,
            });
        }
        catch { /* best-effort */ }
    }

    /// <summary>Opens the game's store page URL in the system's default browser.</summary>
    [RelayCommand]
    private void OpenStorePage()
    {
        if (string.IsNullOrEmpty(StorePageUrl)) return;
        try
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
            {
                FileName        = StorePageUrl,
                UseShellExecute = true
            });
        }
        catch { /* best-effort */ }
    }

    [RelayCommand]
    private void OpenExophasePage()
    {
        if (string.IsNullOrWhiteSpace(ExophaseUrl)) return;
        try
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
            {
                FileName        = ExophaseUrl,
                UseShellExecute = true,
            });
        }
        catch { /* best-effort */ }
    }

    [RelayCommand]
    private async System.Threading.Tasks.Task SyncExophaseNowAsync()
    {
        if (string.IsNullOrWhiteSpace(ExophaseUrl) || IsExophaseSyncing) return;
        ExophaseSyncStatus = "Syncing Exophase…";
        IsExophaseSyncing  = true;

        try
        {
            if (OnRequestManualExophaseSyncAsync != null)
            {
                await OnRequestManualExophaseSyncAsync(
                    ExophaseUrl,
                    Platform,
                    Title,
                    CurrentTitleId);
                ExophaseSyncStatus = "Exophase sync finished.";
            }
            else
            {
                ExophaseSyncStatus = "Exophase sync unavailable.";
            }
        }
        catch
        {
            ExophaseSyncStatus = "Exophase sync failed.";
        }
        finally
        {
            IsExophaseSyncing = false;
        }
    }

    [RelayCommand]
    private async System.Threading.Tasks.Task SyncWithLudusaviAsync()
    {
        if (IsLudusaviSyncing) return;
        if (string.IsNullOrWhiteSpace(_currentUsername))
        {
            LudusaviSyncStatus = "Not logged in.";
            return;
        }

        IsLudusaviSyncing  = true;
        LudusaviSyncStatus = "☁ Syncing saves…";
        Services.NotificationService.ShowSaveSyncingNotification(Title);

        try
        {
            // Resolve the emulator save folder on a background thread to avoid blocking
            // the UI while scanning the file system (e.g. DuckStation memcards directory).
            var knownTitleIds = ResolveKnownTitleIdsForCurrentGame();
            string? sourceOverridePath = await System.Threading.Tasks.Task.Run(
                () => ResolveBestEmulatorSavePathOverrideForBackup(knownTitleIds));
            string? preferredTitleId = knownTitleIds.FirstOrDefault();

            var result = await Services.LudusaviService.SyncAsync(
                Platform, Title, _currentUsername, sourceOverridePath, preferredTitleId);

            string statusText = result.Kind switch
            {
                Services.LudusaviService.ResultKind.Synced       => "✓ Saves synced",
                Services.LudusaviService.ResultKind.NoSaveFound  => "No saves found. Check emulator Save Data Path / profile in Settings.",
                Services.LudusaviService.ResultKind.NotInstalled => "Ludusavi not found — set the path in Settings",
                Services.LudusaviService.ResultKind.Cancelled    => result.Message,
                Services.LudusaviService.ResultKind.Error        => $"Sync failed: {result.Message}",
                _                                                 => "Unknown sync result",
            };

            LudusaviSyncStatus = statusText;
            Services.NotificationService.ShowSaveSyncResultNotification(Title, statusText);
        }
        catch (Exception ex)
        {
            LudusaviSyncStatus = $"Sync failed: {ex.Message}";
            Services.NotificationService.ShowSaveSyncResultNotification(Title, LudusaviSyncStatus);
        }
        finally
        {
            IsLudusaviSyncing = false;
        }
    }

    [RelayCommand]
    private async System.Threading.Tasks.Task RestoreWithLudusaviAsync()
    {
        if (IsLudusaviRestoring) return;
        if (string.IsNullOrWhiteSpace(_currentUsername))
        {
            LudusaviSyncStatus = "Not logged in.";
            return;
        }

        IsLudusaviRestoring = true;
        LudusaviSyncStatus  = "↙ Restoring saves…";
        Services.NotificationService.ShowSaveSyncingNotification(Title);

        try
        {
            // Resolve the emulator save folder on a background thread to avoid blocking
            // the UI while scanning the file system (e.g. DuckStation memcards directory).
            var knownTitleIds = ResolveKnownTitleIdsForCurrentGame();
            string? targetOverridePath = await System.Threading.Tasks.Task.Run(
                () => ResolveBestEmulatorSavePathOverrideForBackup(knownTitleIds));
            string? preferredTitleId = knownTitleIds.FirstOrDefault();

            var result = await Services.LudusaviService.RestoreAsync(
                Platform, Title, _currentUsername, targetOverridePath, preferredTitleId);

            string statusText = result.Kind switch
            {
                Services.LudusaviService.ResultKind.Synced       => "✓ Saves restored",
                Services.LudusaviService.ResultKind.NoSaveFound  => "No backup found. Check emulator Save Data Path / profile in Settings.",
                Services.LudusaviService.ResultKind.NotInstalled => "Ludusavi not found — set the path in Settings",
                Services.LudusaviService.ResultKind.Cancelled    => result.Message,
                Services.LudusaviService.ResultKind.Error        => $"Restore failed: {result.Message}",
                _                                                 => "Unknown restore result",
            };

            LudusaviSyncStatus = statusText;
            Services.NotificationService.ShowSaveSyncResultNotification(Title, statusText);
        }
        catch (Exception ex)
        {
            LudusaviSyncStatus = $"Restore failed: {ex.Message}";
            Services.NotificationService.ShowSaveSyncResultNotification(Title, LudusaviSyncStatus);
        }
        finally
        {
            IsLudusaviRestoring = false;
        }
    }

    private bool _serverStarting;

    private bool NeedsServerFirst(GameSettings saved) =>
        saved.Servers.Any(e => e.Enabled && !string.IsNullOrWhiteSpace(e.File))
        && string.IsNullOrEmpty(Lfg?.JoinedEndpoint) && Lfg?.InCrossplayRoom != true && !GameServerService.IsReady(Title);

    private string ServerAddress() =>
        Lfg is { IsHosting: true } && string.Equals(Lfg.HostedGame, Title, StringComparison.OrdinalIgnoreCase)
            ? Lfg.HostedAddress : "127.0.0.1";

    private string ActiveRoomAddress()
    {
        if (Lfg == null) return "";
        return Lfg.IsHosting
            ? RoomConnectionService.MatchingRoomAddress(Lfg.HostedAddress, Lfg.HostedGame, Lfg.HostedPlatform, Title, Platform)
            : RoomConnectionService.MatchingRoomAddress(Lfg.JoinedEndpoint, Lfg.JoinedGame, Lfg.JoinedPlatform, Title, Platform);
    }

    private void ReportMissingRoomAddress()
    {
        SettingsStatus = LfgStatus = "Start or join a room for this game before launching with $IP.";
        NotificationService.ShowDeveloperNotification("Room address unavailable", SettingsStatus);
    }

    private async System.Threading.Tasks.Task StartServerThenLaunchAsync()
    {
        _serverStarting = true;
        try
        {
            SettingsStatus = LfgStatus = "Starting dedicated server…";
            if (!GameServerService.TryStart(Title, ServerAddress(), out var msg, force: GameServerService.IsRunning(Title)))
            { SettingsStatus = LfgStatus = string.IsNullOrEmpty(msg) ? "Dedicated server did not start." : msg; return; }
            if (!await GameServerService.WaitUntilReadyAsync(Title, TimeSpan.FromSeconds(45)))
            { SettingsStatus = LfgStatus = "The dedicated server did not open its port, so the game was not launched. Check the server file and port."; return; }
            SettingsStatus = LfgStatus = "Dedicated server is running — launching.";
        }
        finally { _serverStarting = false; }
        LaunchGame();
    }

    /// <summary>Launches the installed game executable.</summary>
    [RelayCommand]
    private void LaunchGame()
    {
        if (!IsInstalled) return;

        // If the game is already running (tracked), just bring its window to front
        if (IsGameRunning)
        {
            ResumeGameWindow();
            return;
        }

        // Load saved settings to get the preferred exe path / arguments
        var saved = GameSettingsService.Load(Title);

        if (Lfg?.IsVirtualLanFor(Title, Platform) == true && Lfg.VirtualLanInterfaceId == null)
        {
            SettingsStatus = LfgStatus = "The Game.OS virtual network adapter is unavailable. Reconnect before launching.";
            NotificationService.ShowDeveloperNotification("Virtual LAN unavailable", LfgStatus);
            return;
        }

        // A dedicated server must be up (IP:port listening) before the mod client tries to connect to it.
        if (!_serverStarting && NeedsServerFirst(saved))
        {
            _ = StartServerThenLaunchAsync();
            return;
        }

        // First run: nothing to launch yet, so ask once and remember the choice
        if (NeedsLaunchTarget(saved))
        {
            LaunchTargetPromptPath = "";
            LaunchPromptLaunchers.Clear();
            if (!IsRom) foreach (var l in AvailableLaunchers()) LaunchPromptLaunchers.Add(l);
            // Non-Steam/Epic games: Game Settings already has the exe/ROM picker, so go there instead of a bare file dialog.
            if (LaunchPromptLaunchers.Count == 0) { OpenSettingsFromLaunchPrompt(); return; }
            OnPropertyChanged(nameof(HasLaunchPromptLaunchers));
            OnPropertyChanged(nameof(LaunchTargetPromptText));
            ShowLaunchTargetPrompt = true;
            return;
        }

        string roomAddress = ActiveRoomAddress();
        string? exeArgs = string.IsNullOrWhiteSpace(saved.ExeArgs) ? null : saved.ExeArgs;
        bool hasRoomArguments = !IsRom && exeArgs != null && RoomConnectionService.HasAddressPlaceholder(exeArgs);
        if (hasRoomArguments)
        {
            if (!RoomConnectionService.TryExpandRoomArguments(exeArgs!, roomAddress, out var expandedArgs))
            {
                ReportMissingRoomAddress();
                return;
            }
            exeArgs = expandedArgs;
        }

        // Run pre-launch entries first (fire-and-forget, best-effort)
        foreach (var pre in saved.PreLaunch.Where(e => e.Enabled))
            TryStartProcess(pre.Path, pre.Arguments, pre.WaitForReady);

        // ── ROM launch: use configured emulator if available ──────────────────
        if (IsRom)
        {
            if (IsPs2 && saved.PreferRecomp != false && Ps2RecompService.GetBuilt(ResolveIsoPath()) is { } recomp)
            {
                try
                {
                    var psi = new System.Diagnostics.ProcessStartInfo
                    {
                        FileName = recomp.ExePath, Arguments = recomp.Arguments,
                        WorkingDirectory = recomp.WorkingDirectory, UseShellExecute = false,
                    };
                    foreach (var kv in recomp.Environment) psi.Environment[kv.Key] = kv.Value;
                    var proc = System.Diagnostics.Process.Start(psi);
                    if (proc != null)
                    {
                        _runningProcess    = proc;
                        IsGameRunning      = true;
                        PlayButtonIsResume = false;
                        OnRequestPlaytimeTracking?.Invoke(proc, Title, Platform);
                        return;
                    }
                }
                catch { /* fall back to the emulator */ }
            }
            // Determine the ROM file path: saved override → selected drive entry → auto-detected
            string romPath = "";
            if (!string.IsNullOrEmpty(saved.RomPath) && System.IO.File.Exists(saved.RomPath))
                romPath = saved.RomPath;
            else if (_driveInstances.Count > 0)
            {
                int driveIdx = System.Math.Clamp(SelectedDriveIndex, 0, _driveInstances.Count - 1);
                romPath = _driveInstances[driveIdx].ExecutablePath ?? "";
            }

            if (!string.IsNullOrEmpty(romPath))
            {
                // Use the game's preferred emulator when set; otherwise the first enabled one
                var emuSettings = string.IsNullOrWhiteSpace(saved.PreferredEmulatorName)
                    ? EmulatorSettingsService.Load(Platform)
                    : EmulatorSettingsService.LoadByName(Platform, saved.PreferredEmulatorName);

                if (!string.IsNullOrEmpty(emuSettings.EmulatorPath)
                    && System.IO.File.Exists(emuSettings.EmulatorPath)
                    && emuSettings.Enabled)
                {
                    // Replace {rom} placeholder with the ROM path, safely quoting any embedded quotes
                    string safeRomPath = romPath.Replace("\"", "\\\"");
                    string args = emuSettings.Arguments.Replace("{rom}", $"\"{safeRomPath}\"");
                    System.Diagnostics.Process? romProc = null;

                    // ── Switch / Ryujinx achievement reader ──────────────────────────
                    // Always tail the current Ryujinx log for achievement detection.
                    // Keep ReadSwitchLog as an optional toggle only for post-session
                    // full-log snippet recording.
                    string emulatorFileName = Path.GetFileName(emuSettings.EmulatorPath) ?? "";
                    bool isSwitchRyujinx = IsSwitch
                        && emulatorFileName.StartsWith("ryujinx", StringComparison.OrdinalIgnoreCase);
                    if (Lfg?.IsVirtualLanFor(Title, Platform) == true && EmulatorLanService.IsSupported(emuSettings.EmulatorPath))
                    {
                        // Point the emulator at the virtual LAN adapter before it starts
                        string? lanId = Lfg.VirtualLanInterfaceId;
                        string error = "The Game.OS virtual network adapter could not be found.";
                        if (lanId == null || !EmulatorLanService.TryApplyVirtualLan(emuSettings.EmulatorPath, lanId, out error))
                        {
                            SettingsStatus = LfgStatus = error;
                            NotificationService.ShowDeveloperNotification("Emulator LAN setup failed", error);
                            return;
                        }
                    }
                    bool readSwitchLog = isSwitchRyujinx && AppSettingsService.Load().ReadSwitchLog;

                    if (isSwitchRyujinx)
                    {
                        SwitchLogReaderService.DeleteOldLogs(emuSettings.EmulatorPath);
                        if (readSwitchLog)
                        {
                            SwitchLogReaderService.AppendToLauncherLog(
                                $"Launching '{Title}' via Ryujinx — old logs cleared.");
                        }
                    }

                    // ── Xenia log reader: clear stale logs BEFORE launch so the new
                    //    session starts with a clean file (mirrors the Switch pattern).
                    bool readXeniaLog = string.Equals(Platform, "Xbox 360", StringComparison.OrdinalIgnoreCase)
                        && emuSettings.EmulatorPath.Contains("xenia", StringComparison.OrdinalIgnoreCase);
                    if (readXeniaLog)
                        XeniaLogReaderService.DeleteOldLogs(emuSettings.EmulatorPath);

                    try
                    {
                        var psi = new System.Diagnostics.ProcessStartInfo
                        {
                            FileName         = emuSettings.EmulatorPath,
                            Arguments        = args,
                            UseShellExecute  = false,
                            WorkingDirectory = System.IO.Path.GetDirectoryName(emuSettings.EmulatorPath) ?? "",
                        };
                        romProc = System.Diagnostics.Process.Start(psi);

                        if (romProc != null)
                        {
                            _runningProcess    = romProc;
                            IsGameRunning      = true;
                            PlayButtonIsResume = false;
                            // Track playtime for ROM games through the emulator process
                            OnRequestPlaytimeTracking?.Invoke(romProc, Title, Platform);
                        }
                    }
                    catch { /* best-effort */ }

                    foreach (var during in saved.DuringLaunch.Where(e => e.Enabled))
                        TryStartProcess(during.Path, during.Arguments);

                    if (saved.PostLaunch.Any(e => e.Enabled))
                        _ = WatchAndRunPostLaunchAsync(romProc, saved.PostLaunch.Where(e => e.Enabled).ToList());

                    // ── Switch log reader: read Ryujinx log after session ends ──────
                    if (isSwitchRyujinx)
                        _ = WatchAndReadSwitchLogAsync(romProc, emuSettings.EmulatorPath, Title, readSwitchLog);

                    // ── Xenia log reader: read achievement unlocks after session ends ──
                    if (readXeniaLog)
                        _ = WatchAndReadXeniaLogAsync(romProc, emuSettings.EmulatorPath, Title);

                    return;
                }

                // No emulator configured — open ROM file with system handler as fallback
                OpenWithSystem(romPath);
            }
            return;
        }

        // ── Regular (PC) game launch ──────────────────────────────────────────
        // Determine the executable to launch:
        // Priority: saved settings ExePath → steam://launch → detected drive entry → open folder
        string? exePath = null;

        if (saved.LaunchMode is "Epic Games" or "Steam")
        {
            if (hasRoomArguments)
            {
                SettingsStatus = "Launch arguments with $IP require a game executable or mod client, not a store launcher.";
                NotificationService.ShowDeveloperNotification("Room arguments unavailable", SettingsStatus);
                return;
            }
            if (saved.LaunchMode == "Epic Games" && TryLaunchViaEpic()) return;
            if (saved.LaunchMode == "Steam" && TryLaunchViaSteam()) return;
        }

        if (!string.IsNullOrEmpty(saved.ExePath) && IsLaunchTargetAvailable(saved.ExePath))
        {
            exePath = saved.ExePath;
        }
        else if (_steamAppId > 0)
        {
            if (hasRoomArguments)
            {
                SettingsStatus = "Select the game executable in Game Settings to use launch arguments with $IP.";
                NotificationService.ShowDeveloperNotification("Room arguments unavailable", SettingsStatus);
                return;
            }
            // Launch through the Steam client so overlays and cloud saves work correctly.
            // steam:// is handled by the OS shell; we cannot track the resulting game process,
            // so process-based playtime tracking and post-launch watchers are not applicable.
            try
            {
                System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
                {
                    FileName        = $"steam://launch/{_steamAppId}",
                    UseShellExecute = true,
                });
            }
            catch (Exception ex)
            {
                DevLogService.Log($"[LaunchGame] Steam launch failed for AppId {_steamAppId}: {ex.Message}");
            }
            return;
        }
        else if (hasRoomArguments && EpicLaunchUrl() != null)
        {
            SettingsStatus = "Select the game executable in Game Settings to use launch arguments with $IP.";
            NotificationService.ShowDeveloperNotification("Room arguments unavailable", SettingsStatus);
            return;
        }
        else if (TryLaunchViaEpic())
        {
            return;
        }
        else if (_driveInstances.Count > 0)
        {
            int idx   = System.Math.Clamp(SelectedDriveIndex, 0, _driveInstances.Count - 1);
            var entry = _driveInstances[idx];
            if (!string.IsNullOrEmpty(entry.ExecutablePath))
                exePath = entry.ExecutablePath;
        }

        if (!string.IsNullOrEmpty(exePath))
        {
            // Save the resolved exe path so "Continue Playing" reuses it next session
            if (string.IsNullOrEmpty(saved.ExePath) || saved.ExePath != exePath)
            {
                saved.ExePath    = exePath;
                saved.GameTitle  = Title;
                GameSettingsService.Save(saved);
            }

            System.Diagnostics.Process? gameProc = null;
            var keptProfiles = new List<(string User, int Player)>();
            try
            {
                var baselinePids = CaptureProcessSnapshot();
                bool nonFileLaunchTarget = IsNonFileLaunchTarget(exePath);
                var psi = new System.Diagnostics.ProcessStartInfo
                {
                    FileName         = exePath,
                    UseShellExecute  = true,
                };
                if (!nonFileLaunchTarget)
                    psi.WorkingDirectory = System.IO.Path.GetDirectoryName(exePath) ?? "";
                if (!string.IsNullOrEmpty(exeArgs))
                    psi.Arguments = exeArgs;
                string padMap = PeerPartyService.BuildPadMap(ActiveControllerProfile);
                bool viaPeerParty = !nonFileLaunchTarget && (PeerPartyService.WantsWrap(saved) || padMap != "") && PeerPartyService.IsAvailable
                    && exePath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase);
                if (viaPeerParty)
                {
                    PeerPartyService.PrepareHeadless();
                    psi.FileName = PeerPartyService.ExePath;
                    psi.Arguments = PeerPartyService.BuildArguments(saved, exePath, exeArgs, StoreAccountsService.CurrentUser);
                    psi.UseShellExecute = false;
                    foreach (var kv in PeerPartyService.BuildEnvironment(saved)) psi.Environment[kv.Key] = kv.Value;
                    if (padMap != "") psi.Environment["GAMEOS_PAD_MAP"] = padMap;
                    SplitScreenControlService.Begin();
                    psi.Environment[SplitScreenControlService.EnvName] = SplitScreenControlService.Dir;
                    var kept = new List<(string User, int Player)>();
                    if (saved.SplitScreen.Enabled)
                        for (int p = 2; p <= Math.Clamp(saved.SplitScreen.Players, 2, 4); p++)
                        {
                            string u = p - 2 < saved.SplitScreen.Profiles.Count ? saved.SplitScreen.Profiles[p - 2] : "";
                            if (string.IsNullOrWhiteSpace(u) || saved.SplitScreen.SharedSaves) continue;
                            ProfileSavesService.Restore(u, exePath, p);
                            kept.Add((u, p));
                        }
                    keptProfiles = kept;
                    psi.WorkingDirectory = System.IO.Path.GetDirectoryName(exePath) ?? "";
                }
                else if (PeerPartyService.WantsWrap(saved))
                    SettingsStatus = LfgStatus = "Other services and split screen need the Windows build, so the game launched normally.";
                gameProc = System.Diagnostics.Process.Start(psi);
                if (gameProc != null && keptProfiles.Count > 0)
                {
                    var toKeep = keptProfiles; string keptExe = exePath;
                    gameProc.EnableRaisingEvents = true;
                    gameProc.Exited += (_, _) => { foreach (var (u, p) in toKeep) ProfileSavesService.Keep(u, keptExe, p); };
                }

                if (gameProc != null)
                {
                    _runningProcess    = gameProc;
                    IsGameRunning      = true;
                    PlayButtonIsResume = false;
                    bool useFallbackTracking = nonFileLaunchTarget || viaPeerParty || IsExternalLauncherPath(exePath);
                    if (useFallbackTracking)
                        OnRequestPlaytimeTrackingFallback?.Invoke(exePath, Title, Platform, baselinePids);
                    else
                        OnRequestPlaytimeTracking?.Invoke(gameProc, Title, Platform);

                    foreach (var during in saved.DuringLaunch.Where(e => e.Enabled))
                        TryStartProcess(during.Path, during.Arguments);

                    if (string.Equals(Platform, "PC", StringComparison.OrdinalIgnoreCase))
                        _ = WatchAndReadPcAchievementFilesAsync(gameProc, exePath, Title);
                }
                else if (nonFileLaunchTarget)
                {
                    IsGameRunning      = true;
                    PlayButtonIsResume = false;
                    OnRequestPlaytimeTrackingFallback?.Invoke(exePath, Title, Platform, baselinePids);
                }
            }
            catch { /* best-effort */ }

            // Register post-launch watcher (fire-and-forget)
            if (saved.PostLaunch.Any(e => e.Enabled))
                _ = WatchAndRunPostLaunchAsync(gameProc, saved.PostLaunch.Where(e => e.Enabled).ToList());
        }
        else if (!string.IsNullOrEmpty(ActiveDrivePath))
        {
            // Fallback: open the game folder
            OpenWithSystem(ActiveDrivePath);
        }
    }

    /// <summary>
    /// Callback wired by MainViewModel so the detail view-model can request
    /// playtime tracking for a launched game process without directly referencing
    /// the service (keeps the VM testable).
    /// </summary>
    public Action<System.Diagnostics.Process, string, string>? OnRequestPlaytimeTracking { get; set; }
    public Action<string, string, string, HashSet<int>>? OnRequestPlaytimeTrackingFallback { get; set; }
    public Func<string, string, string, string?, System.Threading.Tasks.Task>? OnRequestManualExophaseSyncAsync { get; set; }

    /// <summary>
    /// Callback wired by MainViewModel to persist a newly-unlocked achievement
    /// (from the Xenia log) to the cloud so it survives across sessions and
    /// won't re-fire a toast notification on the next emulator restart.
    /// Parameters: (platform, gameTitle, achievementId, achievementName, iconUrl)
    /// </summary>
    public Func<string, string, string, string, string?, System.Threading.Tasks.Task>? OnRequestAchievementUnlockAsync { get; set; }

    /// <summary>
    /// Callback wired by MainViewModel so the library card denominator can be
    /// updated as soon as the full achievement template is loaded.
    /// Parameters: (platform, title, totalCount)
    /// </summary>
    public Action<string, string, int>? OnAchievementTotalLoaded { get; set; }

    /// <summary>
    /// Callback wired by MainViewModel to persist the full achievement list
    /// (locked and unlocked) for a ROM-platform game to the per-game cloud folder.
    /// Fired from <see cref="FetchAndDisplayAchievementsAsync"/> for non-PC platforms.
    /// Parameters: (platform, titleKey, gameTitle, allAchievements)
    /// </summary>
    public Func<string, string, string, System.Collections.Generic.IReadOnlyList<Achievement>, System.Threading.Tasks.Task>? OnFullAchievementListReadyAsync { get; set; }

    /// <summary>
    /// Callback wired by MainViewModel to update the in-memory library entry's
    /// <c>GameAchievements</c> after the full template merge completes.
    /// Keeps <c>cloudGame.GameAchievements</c> in sync with the template-matched
    /// unlock list so the next time game info is opened the correct set is preloaded.
    /// Parameters: (platform, gameTitle, unlockedAchievements)
    /// </summary>
    public Func<string, string, System.Collections.Generic.IReadOnlyList<Achievement>, System.Threading.Tasks.Task>? OnAchievementsMergedAsync { get; set; }

    /// <summary>
    /// Exposes the resolved Steam AppId for the currently-loaded game.
    /// Used by MainViewModel to find the matching library entry by AppId when
    /// the enriched game title differs from the local folder name.
    /// </summary>
    public int CurrentSteamAppId => _steamAppId;

    /// <summary>
    /// Brings the currently-running game window to the foreground.
    /// Tries the main window handle first; falls back to opening the game folder.
    /// This is a best-effort operation — it may not work on all platforms.
    /// </summary>
    public void ResumeGameWindow()
    {
        var proc = _runningProcess;
        if (proc == null) return;

        try
        {
            if (proc.HasExited)
            {
                IsGameRunning      = false;
                PlayButtonIsResume = false;
                _runningProcess    = null;
                return;
            }

            if (OperatingSystem.IsWindows())
            {
                var hwnd = proc.MainWindowHandle;
                if (hwnd != nint.Zero)
                {
                    Services.NativeMethods.ShowWindow(hwnd, Services.NativeMethods.SW_RESTORE);
                    Services.NativeMethods.SetForegroundWindow(hwnd);
                    return;
                }
            }

            // Non-Windows or no main window handle: open the game folder as fallback
            if (!string.IsNullOrEmpty(ActiveDrivePath))
                OpenWithSystem(ActiveDrivePath);
        }
        catch { /* best-effort */ }
    }

    /// <summary>Raised when the user clicks Browse… next to the Pre-Launch path input.</summary>
    public System.Action<System.Action<string>>? BrowseLaunchPathRequested { get; set; }

    [RelayCommand]
    private void BrowsePreLaunch()
        => BrowseLaunchPathRequested?.Invoke(path => NewPreLaunchPath = path);

    [RelayCommand]
    private void BrowseDuringLaunch()
        => BrowseLaunchPathRequested?.Invoke(path => NewDuringLaunchPath = path);

    [RelayCommand]
    private void BrowsePostLaunch()
        => BrowseLaunchPathRequested?.Invoke(path => NewPostLaunchPath = path);

    [RelayCommand]
    private void AddServer()
    {
        _editingServerId = null;
        ServerEditName = ServerEditFile = ServerEditArgs = ServerEditPort = "";
        IsServerEditorOpen = true;
    }

    [RelayCommand]
    private void EditServer(GameServerEntry? entry)
    {
        if (entry == null) return;
        _editingServerId = entry.Id;
        ServerEditName = entry.Name; ServerEditFile = entry.File; ServerEditArgs = entry.Args;
        ServerEditPort = entry.Port > 0 ? entry.Port.ToString() : "";
        IsServerEditorOpen = true;
    }

    [RelayCommand]
    private void BrowseServerFile() => BrowseLaunchPathRequested?.Invoke(path => ServerEditFile = path);

    [RelayCommand]
    private void CancelServerEdit() => IsServerEditorOpen = false;

    [RelayCommand]
    private void SaveServer()
    {
        if (string.IsNullOrWhiteSpace(ServerEditName) || string.IsNullOrWhiteSpace(ServerEditFile))
        { SettingsStatus = "Give the server a name and choose its script/exe."; return; }
        var entry = ServerEntries.FirstOrDefault(e => e.Id == _editingServerId);
        bool isNew = entry == null;
        entry ??= new GameServerEntry();
        entry.Name = ServerEditName.Trim();
        entry.File = ServerEditFile.Trim();
        entry.Args = ServerEditArgs.Trim();
        entry.Port = int.TryParse(ServerEditPort.Trim(), out var port) && port is > 0 and <= 65535 ? port : 0;
        if (isNew) ServerEntries.Add(entry);
        else { int i = ServerEntries.IndexOf(entry); ServerEntries[i] = entry; }
        IsServerEditorOpen = false;
        PersistServers();
    }

    [RelayCommand]
    private void DeleteServer(GameServerEntry? entry)
    {
        if (entry == null) return;
        ServerEntries.Remove(entry);
        PersistServers();
    }

    [RelayCommand]
    private void ToggleServer(GameServerEntry? entry)
    {
        if (entry == null) return;
        entry.Enabled = !entry.Enabled;
        int i = ServerEntries.IndexOf(entry);
        if (i >= 0) ServerEntries[i] = entry;
        PersistServers();
    }

    private void PersistServers()
    {
        var saved = GameSettingsService.Load(Title);
        saved.GameTitle = Title;
        saved.Servers = ServerEntries.ToList();
        GameSettingsService.Save(saved);
        SettingsStatus = "✓  Servers saved.";
    }

    /// <summary>
    /// The per-system metadata cache, wired by MainViewModel at startup.
    /// Used by <see cref="FetchAndDisplayAchievementsAsync"/> to load achievements.json
    /// from disk instead of re-downloading from GitHub every time a game detail is opened.
    /// </summary>
    public Services.GameMetadataCacheService? CacheService { get; set; }

    private static bool IsLaunchTargetAvailable(string path)
        => System.IO.File.Exists(path) || IsNonFileLaunchTarget(path);

    private static bool IsNonFileLaunchTarget(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        var trimmed = path.Trim();
        if (trimmed.StartsWith("shell:", StringComparison.OrdinalIgnoreCase))
            return true;
        if (Uri.TryCreate(trimmed, UriKind.Absolute, out var uri))
            return !uri.IsFile;
        return false;
    }

    private bool IsExternalLauncherPath(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || IsNonFileLaunchTarget(path))
            return false;

        try
        {
            string fullPath = Path.GetFullPath(path);
            foreach (var drive in _driveInstances)
            {
                if (string.IsNullOrWhiteSpace(drive.FolderPath))
                    continue;

                string folder = Path.GetFullPath(drive.FolderPath);
                if (fullPath.StartsWith(folder + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(fullPath, folder, StringComparison.OrdinalIgnoreCase))
                    return false;
            }
        }
        catch
        {
            return false;
        }

        return _driveInstances.Count > 0;
    }

    private static int TryResolveSteamAppId(Game game, LocalGame? localGame = null)
    {
        if (game.SteamAppId.HasValue && game.SteamAppId.Value > 0)
            return (int)game.SteamAppId.Value;

        if (!string.IsNullOrWhiteSpace(game.TitleId))
        {
            string titleId = game.TitleId.Trim();
            if (titleId.StartsWith("steam:", StringComparison.OrdinalIgnoreCase))
                titleId = titleId[6..];

            if (int.TryParse(titleId, out int steamId) && steamId > 0)
                return steamId;
        }

        // Fall back to reading steam_appid.txt from the installed game folder
        if (localGame != null)
        {
            int folderAppId = SteamEmuAchievementService.TryReadAppIdFromFolder(localGame.FolderPath);
            if (folderAppId > 0) return folderAppId;
        }

        return 0;
    }

    private static HashSet<int> CaptureProcessSnapshot()
    {
        try
        {
            return System.Diagnostics.Process.GetProcesses()
                .Select(p => p.Id)
                .ToHashSet();
        }
        catch
        {
            return new HashSet<int>();
        }
    }

    private static void TryStartProcess(string path, string? args, bool waitForReady = false)
    {
        if (string.IsNullOrEmpty(path)) return;
        try
        {
            if (IsNonFileLaunchTarget(path))
            {
                var shellPsi = new System.Diagnostics.ProcessStartInfo
                {
                    FileName        = path,
                    UseShellExecute = true,
                };
                if (!string.IsNullOrEmpty(args))
                    shellPsi.Arguments = args;
                System.Diagnostics.Process.Start(shellPsi);
                return;
            }

            if (waitForReady)
            {
                // WaitForInputIdle waits until the process finishes starting and its message
                // loop is idle — meaning the main window is ready for input.
                // NOTE: WaitForInputIdle only works for GUI applications with a Win32 message
                // loop (e.g. Steam, Epic Games Launcher). It has no effect on console-only
                // apps, services, or non-Windows platforms. For those, the game launches
                // immediately after the process starts.
                var psi = new System.Diagnostics.ProcessStartInfo
                {
                    FileName         = path,
                    UseShellExecute  = false,
                    WorkingDirectory = System.IO.Path.GetDirectoryName(path) ?? "",
                };
                if (!string.IsNullOrEmpty(args))
                    psi.Arguments = args;
                var proc = System.Diagnostics.Process.Start(psi);
                if (proc != null)
                {
                    try { proc.WaitForInputIdle(30_000); } catch { /* best-effort */ }
                }
            }
            else
            {
                var psi = new System.Diagnostics.ProcessStartInfo
                {
                    FileName         = path,
                    UseShellExecute  = true,
                    WorkingDirectory = System.IO.Path.GetDirectoryName(path) ?? "",
                };
                if (!string.IsNullOrEmpty(args))
                    psi.Arguments = args;
                System.Diagnostics.Process.Start(psi);
            }
        }
        catch { /* best-effort */ }
    }

    /// <summary>Maximum time to wait for a game/emulator process to exit.</summary>
    private const int MaxEmulatorWaitHours = 24;
    /// <summary>Milliseconds to wait after the emulator exits for its log file to be fully flushed.</summary>
    private const int LogFlushDelayMs = 500;
    /// <summary>Milliseconds between Xenia log-poll intervals while the game is running.</summary>
    private const int XeniaPollIntervalMs = 2000;
    /// <summary>Milliseconds between Ryujinx achievement-poll intervals while the game is running.</summary>
    private const int SwitchPollIntervalMs = 3000;
    /// <summary>Milliseconds between Steam emulator achievement polls while the game is running.</summary>
    private const int SteamEmuPollIntervalMs = 3000;

    private static async System.Threading.Tasks.Task WatchAndRunPostLaunchAsync(
        System.Diagnostics.Process? gameProc, List<LaunchEntry> postEntries)
    {
        if (gameProc != null)
        {
            try
            {
                // Wait up to MaxEmulatorWaitHours for the game process to exit
                using var cts = new System.Threading.CancellationTokenSource(
                    System.TimeSpan.FromHours(MaxEmulatorWaitHours));
                await gameProc.WaitForExitAsync(cts.Token);
            }
            catch { /* process may have already exited or be inaccessible */ }
            finally
            {
                gameProc.Dispose();
            }
        }

        foreach (var post in postEntries)
            TryStartProcess(post.Path, post.Arguments);
    }

    /// <summary>
    /// Monitors the Ryujinx log in real-time while the game runs and fires toast
    /// notifications when Switch achievement conditions are detected.  After the
    /// game exits, also completes the normal log-snippet recording.
    /// </summary>
    private async System.Threading.Tasks.Task WatchAndReadSwitchLogAsync(
        System.Diagnostics.Process? gameProc, string ryujinxExePath, string gameTitle, bool writeSessionLogSnippet)
    {
        bool notifyRyujinxLogStatus = AppSettingsService.Load().NotifyRyujinxLogStatus;
        bool notifiedLogFound       = false;
        bool notifiedReadingLog     = false;

        void ShowRyujinxLogStatusNotification(string body)
        {
            if (!notifyRyujinxLogStatus) return;
            Services.NotificationService.ShowDeveloperNotification("Ryujinx log watcher", body);
        }

        // ── Build the set of already-unlocked achievement names from the cache ──
        string? cachePath = CacheService?.GetCachedAchievementsPath("Switch", null, gameTitle);
        var alreadyCachedNames = new System.Collections.Generic.HashSet<string>(
            StringComparer.OrdinalIgnoreCase);

        if (!string.IsNullOrEmpty(cachePath) && System.IO.File.Exists(cachePath))
        {
            try
            {
                var cachedJson = System.IO.File.ReadAllText(cachePath);
                var cached = System.Text.Json.JsonSerializer.Deserialize<List<Achievement>>(cachedJson);
                if (cached != null)
                {
                    foreach (var a in cached.Where(a => a.IsUnlocked && !string.IsNullOrEmpty(a.Name)))
                        alreadyCachedNames.Add(a.Name);
                }
            }
            catch { /* best-effort */ }
        }

        // ── Real-time achievement detection ─────────────────────────────────────
        var session      = new SwitchAchievementDetectorService.SessionState();
        var translations = SwitchTranslateService.Load();
        long fileOffset  = 0;
        long reportOffset = 0;
        string? logPath  = null;

        void AnnounceSwitchUnlock(string achName, string gameTitle)
        {
                Services.NotificationService.ShowAchievementUnlockedNotification(achName, gameTitle);
                DevLogService.Log($"[SwitchAch] Unlocked: {achName}");

                // Update in-memory achievement list so the detail view reflects the unlock
                Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                {
                    var existing = Achievements.FirstOrDefault(a =>
                        string.Equals(a.Name, achName, StringComparison.OrdinalIgnoreCase));
                    string resolvedAchievementId = achName;
                    string? iconUrl = null;
                    if (existing != null)
                    {
                        if (!string.IsNullOrWhiteSpace(existing.AchievementId))
                            resolvedAchievementId = existing.AchievementId;
                        iconUrl = existing.IconUrl;
                        existing.UnlockedAt = DateTime.UtcNow.ToString("o");
                        RefreshVisibleAchievements();
                    }

                    if (OnRequestAchievementUnlockAsync != null)
                        _ = OnRequestAchievementUnlockAsync(
                            "Switch", gameTitle, resolvedAchievementId, achName, iconUrl);
                });
        }

        async System.Threading.Tasks.Task PollOnceAsync()
        {
            if (string.IsNullOrEmpty(logPath))
            {
                string? latestLogPath = SwitchLogReaderService.FindLatestLog(ryujinxExePath);
                if (!string.IsNullOrEmpty(latestLogPath))
                {
                    logPath = latestLogPath;
                    if (!notifiedLogFound)
                    {
                        ShowRyujinxLogStatusNotification($"Ryujinx log found for {gameTitle}");
                        notifiedLogFound = true;
                    }
                }
            }

            if (string.IsNullOrEmpty(logPath)) return;
            if (!notifiedReadingLog)
            {
                ShowRyujinxLogStatusNotification("Reading Ryujinx log...");
                notifiedReadingLog = true;
            }

            if (SwitchAchievementDetectorService.IsSuperMarioOdyssey(gameTitle) ||
                Achievements.Any(a => a.AchievementId.StartsWith("report:", StringComparison.OrdinalIgnoreCase)))
            {
                var reports = SwitchPlayReportService.ReadNew(logPath, ref reportOffset);
                foreach (string achName in SwitchAchievementDetectorService.DetectReportUnlocks(
                             gameTitle, reports, session, alreadyCachedNames, Achievements))
                    AnnounceSwitchUnlock(achName, gameTitle);
            }

            var newResults = SwitchLogReaderService.ReadRaceResultsFromNewContent(logPath, ref fileOffset, out var newGpResults, out var newStageResults);
            if (newResults.Count == 0 && newGpResults.Count == 0 && newStageResults.Count == 0) return;

            var newUnlocks = SwitchAchievementDetectorService.DetectNewUnlocks(
                gameTitle, newResults, newGpResults, newStageResults, session, alreadyCachedNames, Achievements, translations);

            foreach (string achName in newUnlocks) AnnounceSwitchUnlock(achName, gameTitle);
        }

        if (gameProc != null)
        {
            try
            {
                using var cts = new System.Threading.CancellationTokenSource(
                    System.TimeSpan.FromHours(MaxEmulatorWaitHours));

                while (!gameProc.HasExited && !cts.IsCancellationRequested)
                {
                    try { await System.Threading.Tasks.Task.Delay(SwitchPollIntervalMs, cts.Token); }
                    catch (OperationCanceledException) { break; }

                    try { await PollOnceAsync(); }
                    catch { /* best-effort per-poll */ }
                }
            }
            catch { /* process may have already exited or be inaccessible */ }
            finally
            {
                gameProc.Dispose();
            }
        }

        // Give Ryujinx a moment to finish flushing its log to disk
        await System.Threading.Tasks.Task.Delay(LogFlushDelayMs);

        // Final poll to catch any events written just before/after exit
        try { await PollOnceAsync(); }
        catch { /* best-effort */ }

        // Queue de-identified play reports for the shared achievement pipeline (signed-in users only).
        if (!string.IsNullOrEmpty(_currentUsername))
        {
            string? upLog = logPath ?? SwitchLogReaderService.FindLatestLog(ryujinxExePath);
            string? upId = _currentLocalRom?.TitleId ?? _databaseTitleId;
            if (string.IsNullOrEmpty(upId))
                upId = Services.GitHubDataService.TryGetTitleIdFromLocalCache("Switch", gameTitle);
            var loaded = string.IsNullOrEmpty(upLog) ? null : SwitchPlayReportService.ReadLoadedApplication(upLog);
            if (string.IsNullOrEmpty(upId)) upId = loaded?.TitleId;
            if (loaded != null && !Services.GitHubDataService.IsTitleIdInLocalCache("Switch", loaded.Value.TitleId))
            {
                string qUser = _currentUsername!, qId = loaded.Value.TitleId, qName = loaded.Value.Name ?? gameTitle;
                _ = System.Threading.Tasks.Task.Run(async () =>
                {
                    try { using var svc = new Services.GitHubDataService(); await svc.QueueSwitchTitleAsync(qUser, qId, qName); }
                    catch (Exception ex) { DevLogService.Log($"[SwitchTitleQueue] Failed: {ex.Message}"); }
                });
            }
            if (!string.IsNullOrEmpty(upLog) && !string.IsNullOrEmpty(upId))
            {
                string u = _currentUsername!;
                _ = System.Threading.Tasks.Task.Run(async () =>
                {
                    try { await SwitchLogUploadService.UploadAsync(u, upId, gameTitle, upLog); }
                    catch (Exception ex) { DevLogService.Log($"[SwitchLogUpload] Failed (will retry next session): {ex.Message}"); }
                });
            }
        }

        // Optional post-session full-log recording (ReadSwitchLog setting).
        if (!writeSessionLogSnippet) return;

        // ── Log-snippet recording (original behaviour) ──────────────────────────
        string? latestLog = logPath ?? SwitchLogReaderService.FindLatestLog(ryujinxExePath);
        if (string.IsNullOrEmpty(latestLog))
        {
            SwitchLogReaderService.AppendToLauncherLog(
                $"'{gameTitle}' session ended — no Ryujinx log file found.");
            return;
        }

        string? titleId = _currentLocalRom?.TitleId ?? _databaseTitleId;
        if (string.IsNullOrEmpty(titleId) && !string.IsNullOrEmpty(gameTitle))
            titleId = Services.GitHubDataService.TryGetTitleIdFromLocalCache("Switch", gameTitle);

        if (!string.IsNullOrEmpty(titleId) && SwitchLogReaderService.HasLogSnippet(titleId))
        {
            SwitchLogReaderService.AppendToLauncherLog(
                $"'{gameTitle}' ({titleId}): log snippet already recorded — skipping.");
            return;
        }

        var fullLines = SwitchLogReaderService.ReadFullLog(latestLog);
        SwitchLogReaderService.WriteSessionToLauncherLogFull(gameTitle, latestLog, fullLines);

        if (!string.IsNullOrEmpty(titleId))
            SwitchLogReaderService.MarkLogSnippetRecorded(titleId);

        if (!string.IsNullOrEmpty(titleId) && !string.IsNullOrEmpty(gameTitle))
        {
            bool alreadyInDb = Services.GitHubDataService.IsTitleIdInLocalCache("Switch", titleId);
            if (!alreadyInDb)
            {
                DevLogService.Log(
                    $"[SwitchLog] '{gameTitle}' ({titleId}) not in DB — queuing submission.");
                _ = System.Threading.Tasks.Task.Run(() => SubmitSwitchGameToDatabaseAsync(titleId, gameTitle));
            }
        }
    }

    /// <summary>
    /// Submits a minimal Switch game entry (TitleId, Title, platform=Switch) to the
    /// Games.Database via the GitHub API, then invalidates the local disk cache so the
    /// next store load picks up the new entry.
    /// </summary>
    private static async System.Threading.Tasks.Task SubmitSwitchGameToDatabaseAsync(
        string titleId, string title)
    {
        try
        {
            DevLogService.Log($"[SwitchDb] Submitting '{title}' ({titleId}) to Games.Database…");
            using var svc = new Services.GitHubDataService();
            // Read the current Switch database file
            const string path = "Switch.Games.json";
            List<Models.DatabaseGame>? games;
            string? sha;
            try
            {
                (games, sha) = await svc.ReadGamesDatabaseFileAsync<List<Models.DatabaseGame>>(path);
            }
            catch
            {
                games = null;
                sha   = null;
            }

            games ??= new List<Models.DatabaseGame>();

            // Double-check the entry is still not there (another client may have uploaded)
            if (games.Any(g =>
                string.Equals(g.TitleId, titleId, StringComparison.OrdinalIgnoreCase)))
            {
                DevLogService.Log($"[SwitchDb] '{title}' ({titleId}) already exists — skipping.");
                return;
            }

            games.Add(new Models.DatabaseGame
            {
                TitleId = titleId,
                Title   = title,
            });

            await svc.WriteGamesDatabaseFileAsync(path, games,
                $"Add Switch game: {title} ({titleId})", sha);

            // Invalidate the local cache so the next fetch picks up the new entry
            Services.GitHubDataService.InvalidatePlatformCache("Switch");
            DevLogService.Log($"[SwitchDb] Successfully submitted '{title}' ({titleId}).");
        }
        catch (Exception ex)
        {
            DevLogService.Log($"[SwitchDb] Failed to submit '{title}': {ex.Message}");
        }
    }

    /// <summary>
    /// Monitors the Xenia log in real-time while the game runs and fires a toast
    /// notification immediately when each new <c>Achievement unlocked:</c> line appears.
    /// After the game exits a final pass ensures no late-written lines are missed.
    /// </summary>
    private async System.Threading.Tasks.Task WatchAndReadXeniaLogAsync(
        System.Diagnostics.Process? gameProc, string xeniaExePath, string gameTitle)
    {
        // ── Pre-load IDs already unlocked before this session ───────────────────
        // Xenia re-replays ALL achievement unlocks on every emulator restart, so
        // we track both the database AchievementId and the lowercased name
        // (which Xenia uses as the key when no numeric ID appears in the log line)
        // to suppress toast notifications for achievements already earned.
        //
        // Primary source: the in-memory Achievements collection, which is always
        // populated before the game is launched and is not affected by the cache
        // folder key (titleId vs sanitised title) used by GetCachedAchievementsPath.
        var processedIds = new System.Collections.Generic.HashSet<string>(
            StringComparer.OrdinalIgnoreCase);

        foreach (var a in Achievements.Where(a => a.IsUnlocked))
        {
            if (!string.IsNullOrEmpty(a.AchievementId))
                processedIds.Add(a.AchievementId);
            // Also add by name so Xenia's name-based IDs are matched
            if (!string.IsNullOrEmpty(a.Name))
                processedIds.Add(a.Name.ToLowerInvariant());
        }

        // Fallback: read the cache file in case the in-memory list was not loaded
        // (e.g. achievements panel was never opened).  Use the correct titleId so
        // the cache folder is resolved reliably (Xbox 360 caches are keyed by titleId).
        if (processedIds.Count == 0)
        {
            string? titleId = _currentLocalRom?.TitleId ?? _databaseTitleId;
            string? cachePath = CacheService?.GetCachedAchievementsPath("Xbox 360", titleId, gameTitle);
            if (!string.IsNullOrEmpty(cachePath) && System.IO.File.Exists(cachePath))
            {
                try
                {
                    var cachedJson = System.IO.File.ReadAllText(cachePath);
                    var cached = System.Text.Json.JsonSerializer.Deserialize<List<Achievement>>(cachedJson);
                    if (cached != null)
                    {
                        foreach (var a in cached.Where(a => a.IsUnlocked))
                        {
                            if (!string.IsNullOrEmpty(a.AchievementId))
                                processedIds.Add(a.AchievementId);
                            if (!string.IsNullOrEmpty(a.Name))
                                processedIds.Add(a.Name.ToLowerInvariant());
                        }
                    }
                }
                catch { /* best-effort */ }
            }
        }

        long fileOffset = 0;
        string? logPath = null;

        void HandleUnlock(string id, string name)
        {
            string nameLower = name.ToLowerInvariant();
            // Suppress toasts for achievements already seen this session (by ID or name).
            // Check before adding so that when id == nameLower the first Add isn't falsely
            // treated as "already seen" by the second Contains check.
            if (processedIds.Contains(id) || processedIds.Contains(nameLower)) return;
            processedIds.Add(id);
            // Avoid a redundant HashSet insert when the ID is already the lowercased name.
            if (id != nameLower) processedIds.Add(nameLower);

            Services.NotificationService.ShowAchievementUnlockedNotification(name, gameTitle);
            DevLogService.Log($"[XeniaAch] Unlocked: {name} (id={id})");

            // Persist unlock to the cloud so it won't re-toast on the next session.
            // Icon URL lookup requires the UI thread — resolve it inside the Post so
            // the icon is available before the cloud call fires.
            if (OnRequestAchievementUnlockAsync != null)
            {
                Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                {
                    string? iconUrl = Achievements
                        .FirstOrDefault(a =>
                            string.Equals(a.AchievementId, id, StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(a.Name, name, StringComparison.OrdinalIgnoreCase))
                        ?.IconUrl;
                    _ = OnRequestAchievementUnlockAsync("Xbox 360", gameTitle, id, name, iconUrl);
                });
            }

            // Update in-memory achievement list
            Avalonia.Threading.Dispatcher.UIThread.Post(() =>
            {
                var existing = Achievements.FirstOrDefault(a =>
                    string.Equals(a.AchievementId, id, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(a.Name, name, StringComparison.OrdinalIgnoreCase));
                if (existing != null)
                {
                    existing.UnlockedAt = DateTime.UtcNow.ToString("o");
                    RefreshVisibleAchievements();
                }
            });
        }

        // ── Real-time polling loop ────────────────────────────────────────────────
        if (gameProc != null)
        {
            try
            {
                using var cts = new System.Threading.CancellationTokenSource(
                    System.TimeSpan.FromHours(MaxEmulatorWaitHours));

                while (!gameProc.HasExited && !cts.IsCancellationRequested)
                {
                    try { await System.Threading.Tasks.Task.Delay(XeniaPollIntervalMs, cts.Token); }
                    catch (OperationCanceledException) { break; }

                    try
                    {
                        logPath ??= XeniaLogReaderService.FindLatestLog(xeniaExePath);
                        if (!string.IsNullOrEmpty(logPath))
                        {
                            foreach (var (id, name) in XeniaLogReaderService.ReadUnlocksFromNewContent(logPath, ref fileOffset))
                                HandleUnlock(id, name);
                        }
                    }
                    catch { /* best-effort per-poll */ }
                }
            }
            catch { /* process may have already exited or be inaccessible */ }
            finally
            {
                gameProc.Dispose();
            }
        }

        // Give Xenia a moment to flush its log to disk
        await System.Threading.Tasks.Task.Delay(LogFlushDelayMs);

        // Final pass to catch any lines written just before exit
        try
        {
            logPath ??= XeniaLogReaderService.FindLatestLog(xeniaExePath);
            if (!string.IsNullOrEmpty(logPath))
            {
                foreach (var (id, name) in XeniaLogReaderService.ReadUnlocksFromNewContent(logPath, ref fileOffset))
                    HandleUnlock(id, name);
            }
        }
        catch { /* best-effort */ }
    }


    /// <summary>
    /// Watches known Steam emulator achievement files during a PC session and
    /// reports only achievements that appear after launch.
    /// Uses <see cref="SteamEmuAchievementService"/> to cover all major emulators:
    /// Goldberg · GBE · GBE Fork · Codex · Plaza · Rune · Online Fix ·
    /// Ali213/ColdAPI · Voices38 · Smart Steam Emu · SSE-R.
    /// </summary>
    private async System.Threading.Tasks.Task WatchAndReadPcAchievementFilesAsync(
        System.Diagnostics.Process? gameProc, string exePath, string gameTitle)
    {
        if (gameProc == null || string.IsNullOrWhiteSpace(exePath))
            return;

        bool notifySteamEmuStatus = AppSettingsService.Load().NotifySteamEmuStatus;
        bool steamEmuFilesFound = SteamEmuAchievementService
            .EnumerateAchievementFiles(exePath, _steamAppId).Any();
        if (notifySteamEmuStatus)
            Services.NotificationService.ShowDeveloperNotification("Steam Emu",
                steamEmuFilesFound ? "Found" : "Not Found");

        // Build the raw→displayName map from steam_settings/achievements.json (GBE / Goldberg).
        // This lets us convert raw API names like "ACH_WIN_GAME" to clean names like "Win The Game"
        // even when the achievements panel hasn't been opened yet (Achievements list is empty).
        var achNameMap = await System.Threading.Tasks.Task.Run(
            () => SteamEmuAchievementService.TryBuildAchievementNameMap(exePath, _steamAppId))
            .ConfigureAwait(false);

        if (notifySteamEmuStatus && achNameMap.Count > 0)
            Services.NotificationService.ShowDeveloperNotification("Steam Emu",
                $"Name map loaded: {achNameMap.Count} entries");

        var knownUnlocks = SteamEmuAchievementService.ReadUnlockedIds(exePath, _steamAppId);
        var sessionUnlocks = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        async System.Threading.Tasks.Task PollOnceAsync()
        {
            var current = SteamEmuAchievementService.ReadUnlockedIds(exePath, _steamAppId);
            foreach (var unlockId in current)
            {
                if (knownUnlocks.Contains(unlockId))
                    continue;

                var resolved = ResolvePcAchievementForUnlock(unlockId);
                string resolvedId = !string.IsNullOrWhiteSpace(resolved?.AchievementId)
                    ? resolved!.AchievementId
                    : unlockId;
                string resolvedName = !string.IsNullOrWhiteSpace(resolved?.Name)
                    ? resolved!.Name
                    // Fall back to the steam_settings name map when the Achievements list
                    // hasn't been populated (e.g. user never opened the achievements panel).
                    : (achNameMap.TryGetValue(unlockId, out var mappedName) ? mappedName : unlockId);
                string? iconUrl = resolved?.IconUrl;

                if (sessionUnlocks.Contains(unlockId) ||
                    sessionUnlocks.Contains(resolvedId) ||
                    sessionUnlocks.Contains(resolvedName))
                    continue;

                foreach (var key in EnumerateDistinctAchievementKeys(unlockId, resolvedId, resolvedName))
                {
                    knownUnlocks.Add(key);
                    sessionUnlocks.Add(key);
                }

                Services.NotificationService.ShowAchievementUnlockedNotification(resolvedName, gameTitle);
                DevLogService.Log($"[PcAch] Steam emu unlock detected: {resolvedName} (id={resolvedId}, raw={unlockId}) ({gameTitle})");

                if (OnRequestAchievementUnlockAsync != null)
                    _ = OnRequestAchievementUnlockAsync("PC", gameTitle, resolvedId, resolvedName, iconUrl);

                Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                {
                    // The detail page may now show a different game — don't leak this unlock into it.
                    if (!string.Equals(Title, gameTitle, StringComparison.OrdinalIgnoreCase)) return;
                    var existing = Achievements.FirstOrDefault(a =>
                        string.Equals(a.AchievementId, resolvedId, StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(a.Name, resolvedName, StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(a.AchievementId, unlockId, StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(a.Name, unlockId, StringComparison.OrdinalIgnoreCase));
                    if (existing != null && string.IsNullOrEmpty(existing.UnlockedAt))
                    {
                        existing.UnlockedAt = DateTime.UtcNow.ToString("o");
                    }
                    else if (existing == null)
                    {
                        // Achievement template not yet loaded (user hasn't opened the panel) —
                        // add a stub so the game info page immediately reflects the new unlock.
                        Achievements.Add(new Achievement
                        {
                            AchievementId = resolvedId,
                            Name          = resolvedName,
                            IconUrl       = iconUrl,
                            UnlockedAt    = DateTime.UtcNow.ToString("o"),
                        });
                        HasAchievements = true;
                    }
                    // Always recompute the "Unlocked X / Y" label so the game info page
                    // reflects the new unlock immediately — RefreshVisibleAchievements()
                    // alone does not update AchievementsLabel.
                    int unlockedCount = Achievements.Count(a => a.IsUnlocked);
                    AchievementsLabel = HasAchievements
                        ? $"🏆  Achievements  ({unlockedCount} / {Achievements.Count})"
                        : "🏆  Achievements";
                    RefreshVisibleAchievements();

                    // Sync the full achievement list (locked + unlocked) to the per-game
                    // cloud folder immediately after each unlock so the private repo always
                    // has a complete JSON — not just the single unlocked entry saved by
                    // OnRequestAchievementUnlockAsync.  Only fire when the full template is
                    // already loaded (Achievements.Count > 0); if the user never opened the
                    // achievements panel the template won't be available here, but
                    // OnFullAchievementListReadyAsync will fire the next time the detail
                    // view is opened and the template is fetched.
                    if (OnFullAchievementListReadyAsync != null && Achievements.Count > 0)
                    {
                        string snapshotPlatform = Platform;
                        string snapshotTitle    = Title;
                        string? titleId2        = _currentLocalRom?.TitleId ?? _databaseTitleId;
                        string snapshotTitleKey = titleId2 ?? Title;
                        var snapshotList        = Achievements.ToList().AsReadOnly();
                        _ = System.Threading.Tasks.Task.Run(async () =>
                        {
                            try
                            {
                                await OnFullAchievementListReadyAsync(
                                    snapshotPlatform, snapshotTitleKey, snapshotTitle, snapshotList)
                                    .ConfigureAwait(false);
                            }
                            catch { /* best-effort — cloud write failure must not affect gameplay */ }
                        });
                    }
                });
            }
            await System.Threading.Tasks.Task.CompletedTask;
        }

        try
        {
            using var cts = new System.Threading.CancellationTokenSource(
                System.TimeSpan.FromHours(MaxEmulatorWaitHours));

            while (!gameProc.HasExited && !cts.IsCancellationRequested)
            {
                try { await System.Threading.Tasks.Task.Delay(SteamEmuPollIntervalMs, cts.Token); }
                catch (OperationCanceledException) { break; }

                try { await PollOnceAsync(); }
                catch { /* best-effort per poll */ }
            }
        }
        catch { /* best-effort */ }
        finally
        {
            try { gameProc.Dispose(); } catch { }
        }

        // Final passes: some Steam emulators flush achievement files asynchronously after
        // the game process exits.  Poll immediately on exit then retry twice at 1.5 s
        // intervals (≈ 3 s total) to reliably capture any late-written unlocks.
        for (int finalPass = 0; finalPass < 3; finalPass++)
        {
            try
            {
                if (finalPass > 0)
                    await System.Threading.Tasks.Task.Delay(1500);
                await PollOnceAsync();
            }
            catch { /* best-effort */ }
        }
    }

    private Achievement? ResolvePcAchievementForUnlock(string unlockId)
    {
        if (string.IsNullOrWhiteSpace(unlockId) || Achievements.Count == 0)
            return null;

        var exact = Achievements.FirstOrDefault(a =>
            string.Equals(a.AchievementId, unlockId, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(a.Name, unlockId, StringComparison.OrdinalIgnoreCase));
        if (exact != null)
            return exact;

        string normalizedUnlock = NormalizeAchievementLookupKey(unlockId);
        if (string.IsNullOrEmpty(normalizedUnlock))
            return null;

        return Achievements.FirstOrDefault(a =>
            string.Equals(NormalizeAchievementLookupKey(a.AchievementId), normalizedUnlock, StringComparison.Ordinal) ||
            string.Equals(NormalizeAchievementLookupKey(a.Name), normalizedUnlock, StringComparison.Ordinal));
    }

    /// <summary>
    /// Installs the repack.
    /// - If the repack is a folder containing Setup.exe: runs Setup.exe directly.
    /// - If the repack is an archive (.zip/.rar/.7z): populates the drive-selection
    ///   picker so the user can choose where to extract the game.
    /// - Otherwise: opens the archive with the system extractor.
    /// </summary>
    [RelayCommand]
    private void InstallRepack()
    {
        if (ShowExclusiveInstall)
        {
            PopulateInstallDrives();
            ShowDrivePicker = InstallDrives.Count > 0;
            if (!ShowDrivePicker) InstallStatusMessage = "No drives available to install to.";
            return;
        }
        if (!IsRepack || string.IsNullOrEmpty(RepackPath)) return;
        if (!_skipSourcePicker && InstallSourceCount > 1)
        {
            ShowInstallSourcePicker = true;
            return;
        }
        ShowInstallSourcePicker = false;

        // Folder repack with Setup.exe — run installer directly
        if (IsSetupRepack)
        {
            try
            {
                System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
                {
                    FileName        = RepackPath, // already the Setup.exe path
                    UseShellExecute = true
                });
            }
            catch { /* best-effort */ }
            return;
        }

        // Archive repack — show drive picker so user can choose install location
        bool isArchive = Services.ArchiveExtractor.IsArchive(RepackPath);
        if (isArchive)
        {
            PopulateInstallDrives();
            ShowDrivePicker = InstallDrives.Count > 0;
            if (!ShowDrivePicker)
            {
                // No Games folder found on any drive — fall back to opening the archive
                OpenWithSystem(RepackPath);
            }
            return;
        }

        // Fallback: open with system handler
        OpenWithSystem(RepackPath);
    }

    [RelayCommand]
    private void ChooseRepackInstallSource()
    {
        ShowInstallSourcePicker = false;

        // Re-run the actual repack install flow without re-opening the source picker.
        _skipSourcePicker = true;
        try { InstallRepack(); }
        finally { _skipSourcePicker = false; }
    }

    [RelayCommand]
    private void ChooseSteamInstallSource()
    {
        ShowInstallSourcePicker = false;
        InstallViaSteam();
    }

    [RelayCommand]
    private void CancelInstallSource()
    {
        ShowInstallSourcePicker = false;
    }

    /// <summary>
    /// Called when the user selects a drive from the install-drive picker.
    /// Extracts .zip archives automatically; for .rar and .7z attempts 7-Zip CLI;
    /// falls back to opening with the system extractor if 7-Zip is not found.
    /// </summary>
    [RelayCommand]
    private void SelectInstallDrive(InstallDriveOption? option)
    {
        if (option == null) return;
        ShowDrivePicker = false;

        // Ensure the Games folder exists on the target drive
        string destFolder = Path.Combine(option.GamesFolderPath, Title);
        try { Directory.CreateDirectory(destFolder); } catch { }

        if (ShowExclusiveInstall)
        {
            _ = InstallExclusiveAsync(destFolder);
            return;
        }

        // Write a metadata file with the real display title so the scanner can show
        // the correct game name even when the folder name is an abbreviation (e.g.
        // "LHPCR" installed as "LEGO® Harry Potter™ Collection").
        WriteGameOsTitle(destFolder, Title);

        if (Services.ArchiveExtractor.IsArchive(RepackPath))
            _ = ExtractArchiveAsync(RepackPath, destFolder);
        else
            OpenWithSystem(RepackPath);
    }

    /// <summary>
    /// Writes a <c>.gameos-title</c> file inside <paramref name="gameFolder"/> containing
    /// <paramref name="title"/>, so that the scanner can resolve the real display name
    /// even when the folder name is an opaque abbreviation (e.g. "LHPCR").
    /// </summary>
    private static void WriteGameOsTitle(string gameFolder, string title)
    {
        try
        {
            string path = Path.Combine(gameFolder, ".gameos-title");
            File.WriteAllText(path, title.Trim(), System.Text.Encoding.UTF8);
        }
        catch { /* best-effort */ }
    }

    /// <summary>Dismisses the drive-picker without installing.</summary>
    [RelayCommand]
    private void CancelInstall() => ShowDrivePicker = false;

    /// <summary>
    /// Extracts a .zip/.rar/.7z/.tar archive to <paramref name="destFolder"/> using the managed
    /// extractor (no 7-Zip needed), reporting progress via <see cref="ExtractionProgress"/>.
    /// </summary>
    private async System.Threading.Tasks.Task ExtractArchiveAsync(string archivePath, string destFolder)
    {
        Avalonia.Threading.Dispatcher.UIThread.Post(() =>
        {
            SettingsStatus          = "Extracting archive…";
            InstallStatusMessage    = "⏳  Extracting archive…";
            InstallStatusIsError    = false;
            ExtractionProgress      = 0;
            IsExtracting            = true;
        });
        try
        {
            var progress = new Progress<double>(pct => ExtractionProgress = pct);
            await Services.ArchiveExtractor.ExtractAsync(archivePath, destFolder, progress);

            Avalonia.Threading.Dispatcher.UIThread.Post(() =>
            {
                SettingsStatus          = $"✓  Extracted to {destFolder}";
                InstallStatusMessage    = $"✓  Installed to {destFolder}";
                InstallStatusIsError    = false;
                ExtractionProgress      = 100;
                IsExtracting            = false;
            });
        }
        catch (Exception ex)
        {
            Services.DevLogService.Log($"[ExtractArchive] {archivePath}: {ex}");
            Avalonia.Threading.Dispatcher.UIThread.Post(() =>
            {
                SettingsStatus          = $"Extraction failed: {ex.Message}";
                InstallStatusMessage    = $"⛔  Extraction failed: {ex.Message}";
                InstallStatusIsError    = true;
                IsExtracting            = false;
            });
        }
    }

    private static void OpenWithSystem(string path)
    {
        try
        {
            System.Diagnostics.ProcessStartInfo psi;

            // On Windows, passing a directory path directly as FileName can silently
            // fail.  Invoke explorer.exe explicitly so folders always open correctly.
            if (System.Runtime.InteropServices.RuntimeInformation.IsOSPlatform(
                    System.Runtime.InteropServices.OSPlatform.Windows)
                && Directory.Exists(path))
            {
                psi = new System.Diagnostics.ProcessStartInfo
                {
                    FileName        = "explorer.exe",
                    Arguments       = $"\"{path}\"",
                    UseShellExecute = true,
                };
            }
            else
            {
                psi = new System.Diagnostics.ProcessStartInfo
                {
                    FileName        = path,
                    UseShellExecute = true,
                };
            }

            System.Diagnostics.Process.Start(psi);
        }
        catch { /* best-effort */ }
    }

    /// <summary>
    /// Discovers all drives that already have a Games folder, plus drives that
    /// are ready (have free space) for one to be created, for the drive picker.
    /// </summary>
    private void PopulateInstallDrives()
    {
        InstallDrives.Clear();
        try
        {
            var drives = DriveInfo.GetDrives().Where(d => d.IsReady);

            foreach (var drive in drives)
            {
                try
                {
                    string gamesPath = Path.Combine(drive.RootDirectory.FullName, "Games");
                    bool   exists    = Directory.Exists(gamesPath);
                    long   free      = drive.AvailableFreeSpace;
                    string freeLabel = free >= 1_073_741_824
                        ? $"{free / 1_073_741_824.0:F1} GB free"
                        : $"{free / 1_048_576.0:F0} MB free";

                    InstallDrives.Add(new InstallDriveOption
                    {
                        DriveRoot      = drive.RootDirectory.FullName,
                        GamesFolderPath= gamesPath,
                        FreeSpaceLabel = freeLabel,
                        GamesExists    = exists,
                    });
                }
                catch { /* skip inaccessible drive */ }
            }
        }
        catch { }
    }

    // ── Game Info theme + inline action menu (··· and ☁) ────────────────────
    /// <summary>Game Info card layout ("Default" or "PS5"); pushed from Settings by MainViewModel.</summary>
    [ObservableProperty] private string _gameInfoTheme = "Default";
    public bool IsPs5GameInfo     => string.Equals(GameInfoTheme, "PS5", StringComparison.OrdinalIgnoreCase);
    public bool IsPs6GameInfo     => string.Equals(GameInfoTheme, "PS6", StringComparison.OrdinalIgnoreCase);
    public bool IsSwitchGameInfo  => string.Equals(GameInfoTheme, "Switch", StringComparison.OrdinalIgnoreCase);
    public bool IsSteamGameInfo   => string.Equals(GameInfoTheme, "SteamBPM", StringComparison.OrdinalIgnoreCase);
    public bool IsXbOneGameInfo   => string.Equals(GameInfoTheme, "XBOne", StringComparison.OrdinalIgnoreCase);
    public bool IsDefaultGameInfo => !IsPs5GameInfo && !IsSwitchGameInfo && !IsSteamGameInfo && !IsXbOneGameInfo && !IsPs6GameInfo;
    partial void OnGameInfoThemeChanged(string value)
    {
        OnPropertyChanged(nameof(IsPs5GameInfo));
        OnPropertyChanged(nameof(IsSwitchGameInfo));
        OnPropertyChanged(nameof(IsSteamGameInfo));
        OnPropertyChanged(nameof(IsXbOneGameInfo));
        OnPropertyChanged(nameof(IsPs6GameInfo));
        OnPropertyChanged(nameof(IsDefaultGameInfo));
    }

    [ObservableProperty] private bool   _isActionMenuOpen;
    [ObservableProperty] private string _actionMenuKind = "";
    public bool   IsMoreMenu  => ActionMenuKind == "more";
    public bool   IsCloudMenu => ActionMenuKind == "cloud";
    public string ActionMenuTitle => IsCloudMenu ? "CLOUD SAVES" : "GAME SETTINGS";
    partial void OnActionMenuKindChanged(string value)
    {
        OnPropertyChanged(nameof(IsMoreMenu));
        OnPropertyChanged(nameof(IsCloudMenu));
        OnPropertyChanged(nameof(ActionMenuTitle));
    }

    private void ToggleActionMenu(string kind)
    {
        if (IsActionMenuOpen && ActionMenuKind == kind) { IsActionMenuOpen = false; return; }
        ActionMenuKind = kind;
        if (kind == "cloud")
            CustomSavePath = Services.GameSettingsService.Load(Title).CustomSavePath ?? "";
        IsActionMenuOpen = true;
    }

    [RelayCommand] private void ToggleMoreMenu()  => ToggleActionMenu("more");
    [RelayCommand] private void ToggleCloudMenu() => ToggleActionMenu("cloud");
    [RelayCommand] public void CloseActionMenu()  => IsActionMenuOpen = false;

    [RelayCommand] private void MenuOpenSettings()   { IsActionMenuOpen = false; OpenSettings(); }
    /// <summary>Opens the built-in browser for this game (platform, title).</summary>
    public Action<string, string>? OnOpenBrowserForGame { get; set; }
    [RelayCommand] private void MenuOpenBrowser() { IsActionMenuOpen = false; OnOpenBrowserForGame?.Invoke(Platform, Title); }
    [RelayCommand] private void MenuOpenMods()
    {
        IsActionMenuOpen = false;
        ModSearchText = "";
        IsModsFullScreen = false;
        IsModsInstalledTab = true;
        LoadSwitchMods();       // also refreshes IsSwitch / IsPs2 for the current game
        RebuildBrowseMods();
        RefreshInstalledMods();
        IsModBrowserOpen = true;
    }
    // ── Report a problem (wrong name / picture / multiplayer connection) ───────
    public string[] ReportKinds { get; } = { "Multiplayer connection fix", "Wrong name", "Wrong picture", "Wrong description", "Wrong or missing trailer", "Missing achievements", "Game IDs / store links" };
    [NotifyPropertyChangedFor(nameof(IsReportConnection), nameof(IsReportNeedsSuggestion), nameof(ReportSuggestionHint), nameof(IsReportPicture), nameof(IsReportTrailer), nameof(IsReportChoosable), nameof(IsReportDescription), nameof(IsReportSuggestionText), nameof(IsReportAchievements), nameof(IsReportAppId), nameof(IsReportSteamPicker), nameof(IsReportShowSuggestionBox))]
    [ObservableProperty] private string _reportKind = "Multiplayer connection fix";
    [ObservableProperty] private bool   _isReportOpen;
    [ObservableProperty] private bool   _isReportBusy;
    [ObservableProperty] private string _reportSuggestion = "";
    [ObservableProperty] private string _reportExe = "";
    [ObservableProperty] private string _reportTemplate = "";
    [ObservableProperty] private string _reportPort = "";
    [ObservableProperty] private string _reportStatus = "";
    [NotifyPropertyChangedFor(nameof(IsReportMode), nameof(ReportDialogTitle))]
    [ObservableProperty] private bool _isCoverPickerOnly;
    public bool IsReportMode => !IsCoverPickerOnly;
    public string ReportDialogTitle => IsCoverPickerOnly ? "Change cover" : "Report a problem";
    private string _coverIdentityTitle = "";
    private string _coverIdentityPlatform = "";
    public Action<string, string, string>? OnLocalCoverChanged { get; set; }
    public bool IsReportConnection => ReportKind == "Multiplayer connection fix";
    public bool IsReportNeedsSuggestion => !IsReportConnection;
    public bool IsReportPicture => ReportKind == "Wrong picture";
    public bool IsReportTrailer => ReportKind == "Wrong or missing trailer";
    public bool IsReportDescription => ReportKind == "Wrong description";
    public bool IsReportAchievements => ReportKind == "Missing achievements";
    public bool IsReportAppId => ReportKind == "Game IDs / store links";
    public bool IsReportSteamPicker => IsReportAchievements || IsReportAppId;
    public bool IsReportShowSuggestionBox => IsReportNeedsSuggestion && !IsReportSteamPicker;
    /// <summary>Kinds answered by tapping a tile (picture / trailer) instead of typing.</summary>
    public bool IsReportChoosable => IsReportPicture || IsReportTrailer;
    public bool IsReportSuggestionText => IsReportNeedsSuggestion && !IsReportChoosable;
    public bool CanUseSteamDescription => _steamAppId > 0;

    // ── Wrong picture: choose from SteamGridDB / Steam art (works with a controller: each choice is a button) ──
    public ObservableCollection<PictureChoiceVm> PictureChoices { get; } = new();
    [ObservableProperty] private bool   _isPicturesLoading;
    [ObservableProperty] private string _picturesHint = "";
    private System.Threading.CancellationTokenSource? _picturesCts;

    // ── Missing achievements: find the game on Steam / Exophase, build achievements.json, save locally and queue the upload ──
    public string[] AchSources => Services.AchievementSourceService.Sources;
    [ObservableProperty] private string _achSource = Services.AchievementSourceService.Steam;
    [ObservableProperty] private string _achSearchText = "";
    [ObservableProperty] private bool   _isAchSearching;
    [ObservableProperty] private string _achSearchHint = "";
    public ObservableCollection<AchMatchVm> AchMatches { get; } = new();
    private Services.AchievementSourceMatch? _selectedAchMatch;
    private System.Threading.CancellationTokenSource? _achSearchCts;

    private const string GameOsDbSource = "Game OS database";
    public string[] IdSources => Services.StoreSearchService.Sources;
    [ObservableProperty] private string _idSource = Services.StoreSearchService.All;
    partial void OnIdSourceChanged(string value) { if (IsReportAppId) _ = SearchAchievementSourceAsync(); }

    partial void OnAchSourceChanged(string value) { if (IsReportAchievements) _ = SearchAchievementSourceAsync(); }

    [RelayCommand]
    private async System.Threading.Tasks.Task SearchAchievementSourceAsync()
    {
        _achSearchCts?.Cancel();
        var cts = _achSearchCts = new System.Threading.CancellationTokenSource();
        AchMatches.Clear();
        _selectedAchMatch = null;
        AchSearchHint = "";
        string query = AchSearchText.Trim();
        if (query.Length == 0) return;
        IsAchSearching = true;
        try
        {
            List<Services.AchievementSourceMatch> found;
            if (IsReportAppId)
            {
                bool all = IdSource == Services.StoreSearchService.All;
                var hits = all ? await Services.StoreSearchService.FindBestPerStoreAsync(query, cts.Token)
                               : await Services.StoreSearchService.SearchAsync(IdSource, query, cts.Token);
                if (cts.IsCancellationRequested) return;
                foreach (var h in hits)
                    AchMatches.Add(new AchMatchVm(new Services.AchievementSourceMatch { Source = h.Store, Name = h.Name, Key = h.Id, ThumbUrl = h.ThumbUrl, Url = h.Url }, ChooseAchMatch)
                        { IsSelected = all });
                // An App ID found in the game's own files (steam_appid.txt, emulator ini) is the most reliable one.
                if (all && _steamAppId > 0 && !AchMatches.Any(m => m.Match.Source == Services.StoreSearchService.Steam && m.Match.Key == _steamAppId.ToString()))
                {
                    foreach (var old in AchMatches.Where(m => m.Match.Source == Services.StoreSearchService.Steam).ToList()) AchMatches.Remove(old);
                    AchMatches.Insert(0, new AchMatchVm(new Services.AchievementSourceMatch
                    {
                        Source = Services.StoreSearchService.Steam, Name = $"{Title} (App ID {_steamAppId} from the game's files)", Key = _steamAppId.ToString(),
                        Url = $"https://store.steampowered.com/app/{_steamAppId}/",
                    }, ChooseAchMatch) { IsSelected = true });
                    hits.Add(new Services.StoreHit());
                }
                // Same game already in the Game OS database under another spelling (Disney/Pixar prefix, "Game, The", TCS …).
                var dbMatches = Services.GitHubDataService.FindSimilarGames(string.IsNullOrWhiteSpace(Platform) ? "PC" : Platform, query);
                if (dbMatches.Count == 0 && Platform != "PC") dbMatches = Services.GitHubDataService.FindSimilarGames("PC", query);
                for (int i = 0; i < dbMatches.Count; i++)
                {
                    var g = dbMatches[i].Game;
                    AchMatches.Insert(i, new AchMatchVm(new Services.AchievementSourceMatch { Source = GameOsDbSource, Name = g.Title ?? "", Key = g.Title ?? "", ThumbUrl = g.CoverUrl ?? "", Url = g.StorePageUrl ?? "" }, ChooseAchMatch)
                        { IsSelected = i == 0 && dbMatches[i].Score >= 0.9 });
                }
                if (dbMatches.Count > 0) hits.Add(new Services.StoreHit());
                AchSearchHint = hits.Count == 0 ? "Nothing found. Change the name and search again."
                    : all ? "Best match per store is ticked. Untick any that are wrong (tap to toggle), then Send report."
                    : "Tap every listing that is this game, then Send report.";
                return;
            }
            // A pasted Exophase link skips the search.
            if (!IsReportAppId && AchSource == Services.AchievementSourceService.Exophase && Uri.TryCreate(query, UriKind.Absolute, out var u) && u.Scheme == Uri.UriSchemeHttps)
                found = new() { new Services.AchievementSourceMatch { Source = AchSource, Name = u.AbsolutePath.Trim('/'), Key = query } };
            else
                found = await Services.AchievementSourceService.SearchAsync(IsReportAppId ? Services.AchievementSourceService.Steam : AchSource, query, cts.Token);
            if (cts.IsCancellationRequested) return;
            foreach (var m in found) AchMatches.Add(new AchMatchVm(m, ChooseAchMatch));
            AchSearchHint = found.Count == 0
                ? $"Nothing found on {(IsReportAppId ? Services.AchievementSourceService.Steam : AchSource)}. Change the name and search again" + (AchSource == Services.AchievementSourceService.Exophase ? ", or paste an Exophase game link." : ".")
                : IsReportAppId ? "Pick the right Steam game (its App ID is sent with the report), then Send report." : "Pick the right game, then Send report.";
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) { AchSearchHint = $"Could not search {AchSource}: {ex.Message}"; }
        finally { if (ReferenceEquals(_achSearchCts, cts)) IsAchSearching = false; }
    }

    private void ChooseAchMatch(AchMatchVm choice)
    {
        if (IsReportAppId) { choice.IsSelected = !choice.IsSelected; ReportStatus = ""; return; }
        foreach (var c in AchMatches) c.IsSelected = ReferenceEquals(c, choice);
        _selectedAchMatch = choice.Match;
        ReportSuggestion = choice.Match.PageUrl;
        ReportStatus = "";
    }

    /// <summary>Builds achievements.json from the chosen match, keeps a local copy, queues the Games.Database upload and shows it now.</summary>
    private async System.Threading.Tasks.Task<string> SaveReportedAchievementsAsync(Services.AchievementSourceMatch match)
    {
        var list = await Services.AchievementSourceService.FetchAsync(match, Services.AppSettingsService.Load().SteamApiKey);
        return await SaveAchievementListAsync(list, match.Source, match.SteamAppId);
    }

    /// <summary>Set by the shell: opens the built-in browser on Exophase; the user picks the game page and the list comes back here.</summary>
    public Action<string, string, Func<string, List<Services.SourcedAchievement>, System.Threading.Tasks.Task<string>>>? OnPickExophaseInBrowser { get; set; }

    [RelayCommand]
    private void PickExophaseInBrowser()
    {
        IsReportOpen = false;
        OnPickExophaseInBrowser?.Invoke(Platform, Title, async (pageUrl, list) =>
        {
            ReportSuggestion = pageUrl;
            string result = await SaveAchievementListAsync(list, "Exophase", 0);
            try
            {
                await Services.GameFixService.SubmitAsync(new Services.GameFixReport
                {
                    Kind = "achievements", Game = Title, Platform = Platform, Reporter = _currentUsername ?? "", AppId = _steamAppId,
                    Suggestion = pageUrl, ClientType = "mod client",
                });
                ReportStatus = result + " Thanks, your report was added to the fix queue.";
            }
            catch (Exception ex) { ReportStatus = result + " (report not sent: " + ex.Message + ")"; }
            ReportKind = "Missing achievements";
            IsReportOpen = true;
            return ReportStatus;
        });
    }

    private async System.Threading.Tasks.Task<string> SaveAchievementListAsync(List<Services.SourcedAchievement> list, string source, int steamAppId)
    {
        var opts = new System.Text.Json.JsonSerializerOptions { WriteIndented = true, DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull };

        string? localPath = CacheService?.GetAchievementsCachePath(Platform, CurrentTitleId, Title);
        if (!string.IsNullOrEmpty(localPath))
        {
            System.IO.Directory.CreateDirectory(System.IO.Path.GetDirectoryName(localPath)!);
            await System.IO.File.WriteAllTextAsync(localPath, System.Text.Json.JsonSerializer.Serialize(list, opts));
        }

        string? folder = Services.GitHubDataService.PlatformToDbFolder(Platform);
        bool isPc = string.Equals(Platform, "PC", StringComparison.OrdinalIgnoreCase);
        string? id = isPc && steamAppId > 0 ? steamAppId.ToString()
                   : isPc && _steamAppId > 0 ? _steamAppId.ToString()
                   : CurrentTitleId;
        bool queued = false;
        if (folder != null && !string.IsNullOrEmpty(id) && System.Text.RegularExpressions.Regex.IsMatch(id, "^[A-Za-z0-9_-]+$"))
            queued = Services.DatabaseContributionQueue.EnqueueFile($"Data/{folder}/Games/{id}/achievements.json", list,
                $"Add achievements for {Title} ({Platform}) from {source}");

        PopulateAchievements(list.Select(a => new Achievement
        {
            Platform = Platform, GameTitle = Title, AchievementId = a.achievementId, Name = a.name,
            Description = a.description, IconUrl = a.iconUrl,
        }).ToList());

        string saved = string.IsNullOrEmpty(localPath) ? "" : "saved on this device";
        string up = queued ? "queued for upload" : "not queued (no database id for this game, or already queued)";
        return $"✓ {list.Count} achievements from {source}: {string.Join(", ", new[] { saved, up }.Where(x => x != ""))}.";
    }

    partial void OnReportKindChanged(string value)
    {
        if (value == "Missing achievements" || value == "Game IDs / store links")
        {
            if (string.IsNullOrWhiteSpace(AchSearchText)) AchSearchText = Title;
            _ = SearchAchievementSourceAsync();
        }
        if (value is "Wrong picture" or "Wrong or missing trailer") _ = LoadPictureChoicesAsync();
        else
        {
            _picturesCts?.Cancel();
            PictureChoices.Clear();
            IsPicturesLoading = false;
        }
        if (value != "Wrong description" && ReportSuggestion == "steam") ReportSuggestion = "";
    }

    [RelayCommand]
    private async System.Threading.Tasks.Task LoadPictureChoicesAsync()
    {
        _picturesCts?.Cancel();
        var cts = _picturesCts = new System.Threading.CancellationTokenSource();
        PictureChoices.Clear();
        PicturesHint = "";
        IsPicturesLoading = true;
        try
        {
            var settings = Services.AppSettingsService.Load();
            if (IsReportTrailer)
            {
                var trailers = await Services.SteamStoreService.FindTrailersAsync(Title, _steamAppId, settings.SteamApiKey, cts.Token);
                if (cts.IsCancellationRequested) return;
                foreach (var t in trailers) PictureChoices.Add(new PictureChoiceVm(t, ChoosePicture));
                PicturesHint = trailers.Count == 0 ? "No trailers found. Paste a link below." : "Pick the right trailer, then Send report.";
                return;
            }
            string key = settings.SteamGridDbApiKey;
            var options = await Services.SteamGridDbService.FindAsync(Title, _steamAppId, key, cts.Token);
            if (cts.IsCancellationRequested) return;
            foreach (var o in options) PictureChoices.Add(new PictureChoiceVm(o, ChoosePicture));
            PicturesHint = options.Count == 0
                ? "No pictures found. Add a SteamGridDB API key in Settings, or paste a link below."
                : string.IsNullOrWhiteSpace(key) ? "Showing Steam art only. Add a SteamGridDB API key in Settings for more choices." : "Choose a picture to use locally.";
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) { PicturesHint = "Could not load pictures: " + ex.Message; }
        finally { if (ReferenceEquals(_picturesCts, cts)) IsPicturesLoading = false; }
    }

    private void ChoosePicture(PictureChoiceVm choice)
    {
        foreach (var c in PictureChoices) c.IsSelected = ReferenceEquals(c, choice);
        ReportSuggestion = choice.Url;
        ReportStatus = "";
        if (IsReportPicture) ApplyCover();
    }

    private void SetCoverIdentity()
    {
        _coverIdentityTitle = Title;
        _coverIdentityPlatform = Platform;
    }

    /// <summary>Keeps what the user just reported on this device, so it shows up before the database is updated.</summary>
    private void SaveLocalReport(string kind, string suggestion, List<Services.StoreRef> stores)
    {
        try
        {
            Services.LocalReportOverrideService.Update(_currentUsername ?? "", _coverIdentityPlatform, _coverIdentityTitle, o =>
            {
                if (kind == "name" && suggestion != "") o.Name = suggestion;
                else if (kind == "description" && suggestion != "")
                    o.Description = suggestion == "steam" ? Description : suggestion;
                else if (kind == "trailer" && suggestion != "") o.Trailer = suggestion;
                else if (kind == "appid")
                    foreach (var s in stores)
                    {
                        o.Stores[s.Store] = s;
                        if (s.Store == Services.StoreSearchService.Steam && int.TryParse(s.Id, out var id)) o.SteamAppId = id;
                    }
            });
            if (kind == "name" && suggestion != "") Title = suggestion;
            if (kind == "appid" && stores.FirstOrDefault(s => s.Store == Services.StoreSearchService.Steam) is { } st && int.TryParse(st.Id, out var sid)) _steamAppId = sid;
        }
        catch (Exception ex) { Services.DevLogService.Log($"[Report] Could not save locally: {ex.Message}"); }
    }

    private void RestoreLocalOverrides()
    {
        try
        {
            var o = Services.LocalReportOverrideService.Get(_currentUsername ?? "", _coverIdentityPlatform, _coverIdentityTitle);
            if (o == null) return;
            if (!string.IsNullOrWhiteSpace(o.Name)) Title = o.Name;
            if (!string.IsNullOrWhiteSpace(o.Description)) { _databaseDescription = o.Description; Description = o.Description; }
            if (!string.IsNullOrWhiteSpace(o.Trailer)) PopulateTrailer(o.Trailer);
            if (o.SteamAppId > 0) _steamAppId = (int)o.SteamAppId;
        }
        catch (Exception ex) { Services.DevLogService.Log($"[Report] Could not load local report fixes: {ex.Message}"); }
    }

    /// <summary>
    /// A game that came from a store/API keeps its own identity; a Steam App ID and store links the user added in a report
    /// (e.g. an Epic game that is also on Steam) are layered on top, only filling what the game does not already have.
    /// </summary>
    private void ApplyLocalLinks()
    {
        try
        {
            var o = Services.LocalReportOverrideService.Get(_currentUsername ?? "", _coverIdentityPlatform, _coverIdentityTitle);
            if (o == null) return;
            if (_steamAppId <= 0 && o.SteamAppId > 0)
            {
                _steamAppId = (int)o.SteamAppId;
                IsSteamInstallable   = !IsInstalled;
                SteamInstallUrl      = $"steam://install/{_steamAppId}";
                HasSteamLaunchOption = true;
                if (IsSteamInstallable) IsCloudOnly = false;
            }
            if (!HasStoreUrl && o.Stores.Count > 0)
            {
                var link = o.Stores.Values.OrderBy(x => x.Store == Services.StoreSearchService.Steam ? 0 : 1).FirstOrDefault(x => !string.IsNullOrEmpty(x.Url));
                if (link != null) PopulateStoreUrl(link.Url, Platform, null);
            }
        }
        catch (Exception ex) { Services.DevLogService.Log($"[Report] Could not apply local links: {ex.Message}"); }
    }

    private void RestoreLocalCover()
    {
        RestoreLocalOverrides();
        try
        {
            var cover = Services.LocalCoverService.Get(_currentUsername, _coverIdentityPlatform, _coverIdentityTitle);
            if (cover != null) CoverUrl = cover;
        }
        catch (Exception ex) { Services.DevLogService.Log($"[Cover] Could not load local cover: {ex.Message}"); }
    }

    [RelayCommand]
    private void ApplyCover()
    {
        try
        {
            var url = ReportSuggestion.Trim();
            Services.LocalCoverService.Set(_currentUsername, _coverIdentityPlatform, _coverIdentityTitle, url);
            CoverUrl = url;
            OnLocalCoverChanged?.Invoke(_coverIdentityPlatform, _coverIdentityTitle, url);
            ReportStatus = "Cover saved for this account on this device.";
        }
        catch (Exception ex) { ReportStatus = "Could not save cover: " + ex.Message; }
    }
    public string ReportSuggestionHint => ReportKind switch
    {
        "Wrong name" => "Correct game name",
        "Wrong description" => "Correct description",
        "Wrong or missing trailer" => "Link to the correct trailer (YouTube or video)",
        "Missing achievements" => "Achievements link (blank = let Game OS find them, e.g. from Steam)",
        _ => "Link to the correct picture (blank = let Game OS find one)",
    };

    [RelayCommand]
    private async System.Threading.Tasks.Task UseSteamDescription()
    {
        ReportSuggestion = "steam";
        var info = await Services.SteamStoreService.GetAsync(_steamAppId, "");
        ReportStatus = string.IsNullOrEmpty(info?.Description)
            ? "Steam has no description for this game."
            : "Steam description selected: " + info!.Description;
    }

    [RelayCommand]
    private void MenuOpenReport()
    {
        IsActionMenuOpen = false;
        IsCoverPickerOnly = false;
        ReportExe = System.IO.Path.GetFileName(Services.GameSettingsService.Load(Title).ExePath ?? "");
        ReportTemplate = "";
        ReportPort = "";
        ReportSuggestion = "";
        ReportStatus = "";
        AchSearchText = Title;
        AchMatches.Clear();
        _selectedAchMatch = null;
        PictureChoices.Clear();
        if (IsReportChoosable) _ = LoadPictureChoicesAsync();
        if (IsReportAchievements) _ = SearchAchievementSourceAsync();
        OnPropertyChanged(nameof(CanUseSteamDescription));
        IsReportOpen = true;
    }

    [RelayCommand]
    private void MenuChangeCover()
    {
        IsActionMenuOpen = false;
        IsCoverPickerOnly = true;
        ReportSuggestion = "";
        ReportStatus = "";
        ReportKind = "Wrong picture";
        PictureChoices.Clear();
        _ = LoadPictureChoicesAsync();
        IsReportOpen = true;
    }

    [RelayCommand]
    private void CloseReport()
    {
        _picturesCts?.Cancel();
        IsReportOpen = false;
    }

    [RelayCommand]
    private async System.Threading.Tasks.Task SubmitReport()
    {
        var kind = ReportKind switch
        {
            "Wrong name" => "name", "Wrong picture" => "picture", "Wrong description" => "description",
            "Wrong or missing trailer" => "trailer", "Missing achievements" => "achievements", "Game IDs / store links" => "appid", _ => "connection",
        };
        string matchTitle = kind == "appid" ? AchMatches.FirstOrDefault(m => m.IsSelected && m.Match.Source == GameOsDbSource)?.Match.Key ?? "" : "";
        var pickedStores = kind == "appid"
            ? AchMatches.Where(m => m.IsSelected && m.Match.Source != GameOsDbSource).Select(m => new Services.StoreRef { Store = m.Match.Source, Id = m.Match.Key, Url = m.Match.PageUrl }).ToList()
            : new List<Services.StoreRef>();
        if (kind == "appid" && pickedStores.Count == 0 && matchTitle == "")
        {
            ReportStatus = "Search for the game and tick the right store listing(s) or Game OS database entry first.";
            return;
        }
        if (kind == "picture" && !string.IsNullOrWhiteSpace(ReportSuggestion))
        {
            ApplyCover();
            if (ReportStatus.StartsWith("Could not save", StringComparison.Ordinal)) return;
        }
        try
        {
            IsReportBusy = true;
            string? achResult = null;
            if (kind == "achievements" && _selectedAchMatch != null)
            {
                achResult = await SaveReportedAchievementsAsync(_selectedAchMatch);
                ReportSuggestion = _selectedAchMatch.PageUrl;
            }
            await Services.GameFixService.SubmitAsync(new Services.GameFixReport
            {
                Kind = kind, Game = Title, Platform = Platform, Reporter = _currentUsername ?? "", AppId = pickedStores.FirstOrDefault(s => s.Store == Services.StoreSearchService.Steam) is { } st && int.TryParse(st.Id, out var stId) ? stId : _steamAppId,
                Stores = pickedStores, MatchTitle = matchTitle,
                Suggestion = ReportSuggestion.Trim(), Exe = ReportExe.Trim(), ClientType = "mod client",
                Template = ReportTemplate.Trim(), Port = int.TryParse(ReportPort.Trim(), out var p) && p is > 0 and <= 65535 ? p : 0,
            });
            ReportStatus = kind == "connection"
                ? "✓ Thanks! Everyone with this game and client now gets this connection."
                : kind == "appid" ? "✓ Thanks! The store IDs/links were sent and saved on this device; the game is added to the Game OS database if it is missing."
                : achResult != null ? achResult + " Thanks, your report was added to the fix queue."
                : "✓ Thanks! Your report was added to the fix queue.";
            SaveLocalReport(kind, ReportSuggestion.Trim(), pickedStores);
            if (kind == "appid" && !HasAchievements && pickedStores.FirstOrDefault(x => x.Store == Services.StoreSearchService.Steam) is { } steamRef)
            {
                // Same game on Steam: pull its achievements too (the game keeps its own identity and store).
                try
                {
                    var list = await Services.AchievementSourceService.FetchAsync(
                        new Services.AchievementSourceMatch { Source = Services.AchievementSourceService.Steam, Name = Title, Key = steamRef.Id },
                        Services.AppSettingsService.Load().SteamApiKey);
                    if (list.Count > 0) ReportStatus += " " + await SaveAchievementListAsync(list, "Steam", _steamAppId);
                }
                catch (Exception ex) { Services.DevLogService.Log($"[Report] Steam achievements for linked game failed: {ex.Message}"); }
            }
            string sug = ReportSuggestion.Trim();
            if (kind == "trailer") PopulateTrailer(sug);
            else if (kind == "description" && sug != "")
            {
                var steam = sug == "steam" ? await Services.SteamStoreService.GetAsync(_steamAppId, "") : null;
                string text = sug == "steam" ? steam?.Description ?? "" : sug;
                if (text != "") { _databaseDescription = text; Description = text; }
            }
        }
        catch (Exception ex)
        {
            ReportStatus = kind == "picture" && !string.IsNullOrWhiteSpace(ReportSuggestion)
                ? "Cover saved locally, but the report could not be sent: " + ex.Message
                : "Could not send: " + ex.Message;
        }
        IsReportBusy = false;
    }

    // ── Groups / LFG (shared swarm) ────────────────────────────────────────────
    /// <summary>Set by the shell once the user is signed in.</summary>
    public LfgService? Lfg { get; set; }
    public ObservableCollection<LfgRoom> LfgRooms { get; } = new();
    [ObservableProperty] private bool   _isLfgOpen;
    [ObservableProperty] private bool   _isLfgBusy;
    [ObservableProperty] private string _lfgStatus = "";
    public int[] LfgRoomSizes { get; } = { 2, 4, 6, 8, 10, 12, 16, 24, 32, 48, 64 };
    [ObservableProperty] private int _selectedLfgRoomSize = 8;
    public bool IsLfgHosting => Lfg?.IsHosting == true;
    public bool IsLfgNotHosting => !IsLfgHosting;
    public bool IsLfgConnected => !string.IsNullOrEmpty(Lfg?.JoinedEndpoint);
    public bool NoLfgRooms => LfgRooms.Count == 0;
    public string LfgHeader => $"👥  GROUPS & LFG · {Title} ({Platform})";

    [RelayCommand]
    private async System.Threading.Tasks.Task MenuOpenLfg()
    {
        IsActionMenuOpen = false;
        IsLfgOpen = true;
        await RefreshLfg();
    }

    [RelayCommand] private void CloseLfg() => IsLfgOpen = false;

    private void NotifyLfgState()
    {
        OnPropertyChanged(nameof(IsLfgHosting));
        OnPropertyChanged(nameof(IsLfgNotHosting));
        OnPropertyChanged(nameof(IsLfgConnected));
        OnPropertyChanged(nameof(NoLfgRooms));
        OnPropertyChanged(nameof(LfgHeader));
    }

    [RelayCommand]
    private async System.Threading.Tasks.Task RefreshLfg()
    {
        LfgRooms.Clear();
        if (Lfg == null || !Lfg.IsAvailable) { LfgStatus = "Sign in to your Game.OS account to use Groups & LFG."; NotifyLfgState(); return; }
        IsLfgBusy = true;
        try
        {
            var rooms = await Lfg.ListAsync(Title, Platform);
            foreach (var r in rooms) LfgRooms.Add(r);
        }
        catch (Exception ex) { LfgStatus = "Could not load rooms: " + ex.Message; }
        IsLfgBusy = false;
        NotifyLfgState();
    }

    private async System.Threading.Tasks.Task StartRoomAsync(bool group)
    {
        if (Lfg == null || !Lfg.IsAvailable) { LfgStatus = "Sign in to the Game.OS backend to use Groups & LFG."; return; }
        try
        {
            IsLfgBusy = true;
            await Lfg.HostAsync(Title, Platform, group, SelectedLfgRoomSize);
            LfgStatus = (group ? "✓ Group is live." : "✓ Looking for players…") + " " + Lfg.ConnectionInfo + ".";
        }
        catch (Exception ex) { LfgStatus = "Could not start: " + ex.Message; }
        IsLfgBusy = false;
        await RefreshLfg();
    }

    [RelayCommand] private System.Threading.Tasks.Task StartLfg()   => StartRoomAsync(false);
    [RelayCommand] private System.Threading.Tasks.Task StartGroup() => StartRoomAsync(true);

    [RelayCommand]
    private async System.Threading.Tasks.Task StopLfg()
    {
        Lfg?.StopHosting();
        LfgStatus = "Room closed.";
        await RefreshLfg();
    }

    [RelayCommand]
    private void DisconnectLfg()
    {
        Lfg?.Disconnect();
        LfgStatus = "Disconnected from the room network.";
        NotifyLfgState();
    }

    [RelayCommand]
    private async System.Threading.Tasks.Task JoinLfg(LfgRoom? room)
    {
        if (room == null || Lfg == null) return;
        try
        {
            IsLfgBusy = true;
            string host = await Lfg.JoinAsync(room);
            LfgStatus = $"✓ Joined {host}'s room. {Lfg.ConnectionInfo}. " +
                "Launch with a configured mod-client connect template, or join manually in the game/emulator.";
        }
        catch (Exception ex) { LfgStatus = "Could not join: " + ex.Message; }
        IsLfgBusy = false;
        NotifyLfgState();
    }

    /// <summary>Epic launcher URL for this title when the logged-in account owns it on Epic.</summary>
    private string? EpicLaunchUrl()
    {
        var epic = OwnedStoreGamesService.FindOwned(_currentUsername, Title).FirstOrDefault(o => o.Store == "Epic Games");
        return epic == null || string.IsNullOrEmpty(epic.LaunchId) ? null
            : $"com.epicgames.launcher://apps/{Uri.EscapeDataString(epic.LaunchId)}?action=launch&silent=true";
    }

    private bool TryLaunchViaEpic()
    {
        var url = EpicLaunchUrl();
        if (url == null || !IsInstalled) return false;
        try { System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo { FileName = url, UseShellExecute = true }); return true; }
        catch (Exception ex) { DevLogService.Log($"[LaunchGame] Epic launch failed: {ex.Message}"); return false; }
    }

    [RelayCommand] private void MenuLaunchViaEpic()
    {
        IsActionMenuOpen = false;
        TryLaunchViaEpic();
    }

    [RelayCommand] private void MenuLaunchViaSteam()
    {
        IsActionMenuOpen = false;
        if (_steamAppId <= 0) return;
        try
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
            {
                FileName        = $"steam://launch/{_steamAppId}",
                UseShellExecute = true,
            });
        }
        catch (Exception ex) { DevLogService.Log($"[MenuLaunchViaSteam] {ex.Message}"); }
    }
    [RelayCommand] private async System.Threading.Tasks.Task MenuRefreshAchievements()
    {
        IsActionMenuOpen = false;
        await SyncExophaseNowAsync();
    }
    /// <summary>Raised to let the view show a file/folder picker (true = folder) for the "Other" save location.</summary>
    public System.Action<bool, System.Action<string>>? BrowseCustomSaveRequested { get; set; }

    [ObservableProperty] private string _customSavePath = "";
    public bool HasCustomSavePath => !string.IsNullOrWhiteSpace(CustomSavePath);
    partial void OnCustomSavePathChanged(string value) => OnPropertyChanged(nameof(HasCustomSavePath));

    private void SaveCustomSavePath(string? path)
    {
        var gs = Services.GameSettingsService.Load(Title);
        gs.CustomSavePath = string.IsNullOrWhiteSpace(path) ? null : path;
        Services.GameSettingsService.Save(gs);
        CustomSavePath = gs.CustomSavePath ?? "";
        LudusaviSyncStatus = HasCustomSavePath ? $"Custom save location set: {CustomSavePath}" : "Custom save location cleared.";
    }

    // ── Archive this game into a Game OS repack (.gosrepack) ──
    [ObservableProperty] private bool   _isArchiving;
    [ObservableProperty] private double _archiveProgress;
    [ObservableProperty] private string _archiveStatus = "";

    [RelayCommand]
    private async System.Threading.Tasks.Task ArchiveToRepack()
    {
        if (IsArchiving) return;
        string source;
        if (IsRom)
        {
            var saved = Services.GameSettingsService.Load(Title);
            source = !string.IsNullOrEmpty(saved.RomPath) ? saved.RomPath
                   : _driveInstances.Count > 0 ? _driveInstances[Math.Clamp(SelectedDriveIndex, 0, _driveInstances.Count - 1)].ExecutablePath ?? "" : "";
        }
        else
            source = _driveInstances.Count > 0 ? _driveInstances[Math.Clamp(SelectedDriveIndex, 0, _driveInstances.Count - 1)].FolderPath ?? "" : "";
        if (string.IsNullOrEmpty(source) || !(Directory.Exists(source) || File.Exists(source)))
        {
            ArchiveStatus = "Nothing installed to archive for this game.";
            return;
        }
        string dest = Services.GameOsRepackService.DefaultDestination(source, Title);
        IsArchiving = true; ArchiveProgress = 0; ArchiveStatus = "Archiving…";
        try
        {
            var progress = new Progress<double>(p => ArchiveProgress = p);
            await Services.GameOsRepackService.CreateAsync(source, Title, dest, progress);
            ArchiveStatus = "✓ Saved " + dest + " — it now shows as Ready to Install.";
        }
        catch (Exception ex)
        {
            Services.DevLogService.Log($"[GameOsRepack] {source}: {ex}");
            ArchiveStatus = "Archive failed: " + ex.Message;
        }
        finally { IsArchiving = false; }
    }

    [RelayCommand] private void MenuChooseSaveFolder() => BrowseCustomSaveRequested?.Invoke(true,  p => SaveCustomSavePath(p));
    [RelayCommand] private void MenuChooseSaveFile()   => BrowseCustomSaveRequested?.Invoke(false, p => SaveCustomSavePath(p));
    [RelayCommand] private void MenuClearCustomSave()  => SaveCustomSavePath(null);

    [RelayCommand] private async System.Threading.Tasks.Task MenuBackup()
    {
        IsActionMenuOpen = false;
        await SyncWithLudusaviAsync();
    }
    [RelayCommand] private async System.Threading.Tasks.Task MenuRestore()
    {
        IsActionMenuOpen = false;
        await RestoreWithLudusaviAsync();
    }

    /// <summary>Opens the game settings panel (exe select, arguments, pre/post launch, folder ops).</summary>
    [RelayCommand]
    private void ShowMoreOptions()
    {
        OpenSettings();
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Populate from a cloud library Game
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// Load a cloud library game into the detail view.
    /// </summary>
    /// <param name="game">The cloud library entry.</param>
    /// <param name="localGame">If not null, the game is installed on this drive — shows Play + ··· buttons.</param>
    /// <param name="repack">If not null (and localGame is null), a repack is available — shows Install button.</param>
    /// <param name="knownUnlockedOverride">
    /// Optional enriched list of known-unlocked achievements to use instead of
    /// <see cref="Game.GameAchievements"/> when pre-populating and merging unlocked state.
    /// Pass this when the caller has a richer set (e.g. union of game.GameAchievements and the
    /// global <c>_achievements</c> list) to ensure the template merge shows the correct count.
    /// </param>
    public void LoadFromGame(Game game, LocalGame? localGame = null, LocalRepack? repack = null,
                             LocalRom? localRom = null, List<Achievement>? knownUnlockedOverride = null)
    {
        SetOwnedStores(null);
        ShowSettings    = false;
        ShowModsPanel   = false;
        ShowDrivePicker = false;
        ShowInstallSourcePicker = false;
        HasEpicInstall = false;
        DownloadUrl = "";
        LudusaviSyncStatus  = "";
        IsLudusaviSyncing   = false;
        IsLudusaviRestoring = false;
        _currentLocalRom = localRom;
        Title         = game.Title;
        Platform      = game.Platform;
        SetCoverIdentity();
        Genre         = game.Genre    ?? "";
        Description   = game.Description ?? "";
        RatingStars   = game.RatingStars;
        Price         = game.Price;
        CoverUrl      = game.CoverUrl;
        RestoreLocalCover();
        CoverGradient = game.CoverGradient;
        IsRom         = localRom != null;
        PopulateRegions(localRom?.Regions.Count > 0 ? localRom.Regions : null);
        PopulateStoreUrl(null, game.Platform, null);

        PopulateTrailer(game.TrailerUrl);
        ExophaseUrl = game.ExophaseUrl;
        PopulateScreenshots(game.Screenshots);
        // Use the caller-supplied enriched list when available; fall back to the
        // achievements stored on the game object.  knownUnlockedOverride is built by
        // MainViewModel as the union of game.GameAchievements and the global _achievements
        // list so the template merge has the most complete unlocked-state information.
        var effectiveKnownUnlocked = knownUnlockedOverride ?? game.GameAchievements;
        PopulateAchievements(effectiveKnownUnlocked);
        IsLocalGame = false;
        HasMultipleDrives = false;
        DriveLabels.Clear();

        PopulatePlaytime(game.Platform, game.Title, game.PlaytimeMinutes);
        ApplyInstallState(localGame, repack, localRom);
        ApplyExclusiveState(game.Platform, game.Title);
        // IsCloudOnly: cloud library entry with no local copy of any kind
        IsCloudOnly = !IsInstalled && !IsRepack && !IsSteamInstallable;
        LoadSwitchMods();
        // Resolve _steamAppId BEFORE launching FetchAndDisplayAchievementsAsync so the
        // Steam-emu unlock merge (which checks _steamAppId > 0) runs with the correct value.
        _steamAppId = TryResolveSteamAppId(game, localGame);

        // "Install via Steam" shown for Steam-API games not yet installed locally
        IsSteamInstallable   = _steamAppId > 0 && !IsInstalled;
        SteamInstallUrl      = _steamAppId > 0 ? $"steam://install/{_steamAppId}" : "";
        HasSteamLaunchOption = _steamAppId > 0;
        // Recalculate IsCloudOnly after Steam check (Steam-installable games are not "cloud only")
        if (IsSteamInstallable) IsCloudOnly = false;
        ApplyLocalLinks();
        ResolveStoreInstallSources(game.Title);
        RefreshDisplayTitleId();
        LoadReviews();
        LoadControllerProfiles();

        // Always load the full achievement template from the database so the detail view
        // shows ALL achievements (not just the unlocked subset in GameAchievements).
        // The known-unlocked list is passed so unlocked state is merged after the fetch.
        // NOTE: must be called AFTER _steamAppId, ApplyInstallState, and _driveInstances are
        // set so the Steam-emu unlock scan has the correct exe path and app ID available.
        if (!string.IsNullOrEmpty(game.AchievementsUrl))
            _ = FetchAndDisplayAchievementsAsync(game.AchievementsUrl, effectiveKnownUnlocked);
    }
    /// <param name="localGame">If not null, the game is installed — shows Play + ··· buttons.</param>
    /// <param name="repack">If not null (and localGame is null), a repack is available — shows Install button.</param>
    public void LoadFromStoreGame(StoreGame game, LocalGame? localGame = null, LocalRepack? repack = null,
                                  LocalRom? localRom = null)
    {
        SetOwnedStores(null);
        ShowSettings    = false;
        ShowModsPanel   = false;
        ShowDrivePicker = false;
        ShowInstallSourcePicker = false;
        HasEpicInstall = false;
        DownloadUrl = "";
        LudusaviSyncStatus  = "";
        IsLudusaviSyncing   = false;
        IsLudusaviRestoring = false;
        _currentLocalRom = localRom;
        Title         = game.Title;
        Platform      = game.Platform;
        SetCoverIdentity();
        Genre         = game.Genre;
        Description   = game.Description;
        RatingStars   = game.RatingStars;
        Price         = game.Price;
        ReleaseYear   = game.ReleaseYear;
        CoverUrl      = game.CoverUrl;
        RestoreLocalCover();
        CoverGradient = game.CoverGradient;
        IsRom         = localRom != null;
        PopulateRegions(localRom?.Regions.Count > 0 ? localRom.Regions : null);
        PopulateStoreUrl(game.StorePageUrl, game.Platform, null);

        PopulateTrailer(game.TrailerUrl);
        ExophaseUrl = null;
        PopulateScreenshots(game.Screenshots);
        PopulateAchievements(null);
        IsLocalGame       = false;
        HasMultipleDrives = false;
        DriveLabels.Clear();

        // Load achievements from the database URL when available
        if (!string.IsNullOrEmpty(game.AchievementsUrl))
            _ = FetchAndDisplayAchievementsAsync(game.AchievementsUrl);

        PopulatePlaytime(game.Platform, game.Title);
        ApplyInstallState(localGame, repack, localRom);
        ApplyExclusiveState(game.Platform, game.Title);
        IsCloudOnly = false;
        // Intentionally unconditional — resets IsSwitch=false for non-Switch store games
        // so stale Switch state from a previously viewed game is always cleared.
        LoadSwitchMods();
        _steamAppId          = 0;
        IsSteamInstallable   = false;
        SteamInstallUrl      = "";
        HasSteamLaunchOption = false;
        LoadReviews();
        LoadControllerProfiles();
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Populate from a locally detected LocalGame
    // ─────────────────────────────────────────────────────────────────────────

    // ─────────────────────────────────────────────────────────────────────────
    // Populate from a locally detected LocalGame
    // ─────────────────────────────────────────────────────────────────────────

    public void LoadFromLocalGame(LocalGame game, int externalMinutes = 0)
    {
        SetOwnedStores(null);
        ShowSettings    = false;
        ShowModsPanel   = false;
        ShowDrivePicker = false;
        ShowInstallSourcePicker = false;
        HasEpicInstall = false;
        DownloadUrl = "";
        LudusaviSyncStatus  = "";
        IsLudusaviSyncing   = false;
        IsLudusaviRestoring = false;
        // Reset Switch/Ryujinx state so the Mods button is not incorrectly visible
        // when navigating from a Switch game to a PC game.
        IsSwitch             = false;
        SwitchMods.Clear();
        SwitchModsShown.Clear();
        HasSwitchMods        = false;
        ModsJsonExistsButEmpty = false;
        SwitchModsStatus     = "";
        SwitchModsJsonPath   = "";
        _ryujinxModsJsonPath = null;
        _currentLocalRom = null;
        Title             = game.Title;
        Platform          = "PC";
        SetCoverIdentity();
        Genre             = "";
        CoverGradient     = "#0d2137,#163d5e";
        RatingStars       = "—";
        Price             = null;
        CoverUrl          = null;
        RestoreLocalCover();
        IsRom             = false;
        _databaseDescription = null;
        _databaseTitleId     = null;
        PopulateRegions(null);
        PopulateStoreUrl(null, "PC", null);

        PopulateTrailer(null);
        ExophaseUrl = null;
        Screenshots.Clear();
        HasScreenshots = false;
        PopulateAchievements(null);
        IsLocalGame     = true;
        IsInstalled     = true;
        IsRepack        = false;
        IsSetupRepack   = false;
        IsCloudOnly     = false;
        ShowDrivePicker = false;
        RepackPath     = "";
        RepackSizeLabel = "";

        _driveInstances = game.DriveInstances.Count > 0
            ? game.DriveInstances
            : new List<LocalGameDriveEntry>
            {
                new LocalGameDriveEntry
                {
                    DriveRoot      = game.DriveRoot,
                    FolderPath     = game.FolderPath,
                    ExecutablePath = game.ExecutablePath,
                    ExecutableType = game.ExecutableType,
                }
            };

        DriveLabels.Clear();
        foreach (var d in _driveInstances)
            DriveLabels.Add(d.DriveRoot);

        HasMultipleDrives  = _driveInstances.Count > 1;
        SelectedDriveIndex = 0;
        RefreshActiveDrive();
        PopulatePlaytime("PC", game.Title, externalMinutes);
        _steamAppId = game.SteamAppId > 0
            ? game.SteamAppId
            : SteamEmuAchievementService.TryReadAppIdFromFolder(game.FolderPath);

        // For locally-installed Steam games, show the Steam store page link
        if (game.SteamAppId > 0)
            PopulateStoreUrl($"https://store.steampowered.com/app/{game.SteamAppId}", "PC", null);
        ApplyLocalLinks();

        // A locally-installed Steam game can also be launched via Steam (overlay, cloud saves)
        IsSteamInstallable   = false; // already installed
        SteamInstallUrl      = game.SteamAppId > 0 ? $"steam://install/{game.SteamAppId}" : "";
        HasSteamLaunchOption = game.SteamAppId > 0;
        RefreshDisplayTitleId();
        LoadReviews();
        LoadControllerProfiles();
    }

    /// <summary>
    /// Sets up the detail overlay for a repack archive found on disk.
    /// Shows basic title/size info immediately; the caller should follow up with
    /// <see cref="MainViewModel.EnrichLocalGameDetailAsync"/> to pull real cover
    /// art, description, screenshots and achievements from the Games.Database.
    /// </summary>
    public void LoadFromLocalRepack(LocalRepack repack)
    {
        SetOwnedStores(null);
        ShowSettings    = false;
        ShowDrivePicker = false;
        ShowInstallSourcePicker = false;
        HasEpicInstall = false;
        DownloadUrl = "";
        LudusaviSyncStatus  = "";
        IsLudusaviSyncing   = false;
        IsLudusaviRestoring = false;
        Title             = repack.Title;
        Platform          = "PC";
        SetCoverIdentity();
        Genre             = "";
        CoverGradient     = "#2d1b00,#5c3800";
        RatingStars       = "—";
        Price             = null;
        CoverUrl          = null;
        RestoreLocalCover();
        IsRom             = false;
        _databaseDescription = null;
        _databaseTitleId     = null;
        PopulateRegions(null);
        PopulateStoreUrl(null, "PC", null);

        Description = $"Repack archive ready to install  ·  {repack.SizeLabel}";

        PopulateTrailer(null);
        ExophaseUrl = null;
        Screenshots.Clear();
        HasScreenshots = false;
        PopulateAchievements(null);

        IsLocalGame          = true;
        IsInstalled          = false;
        IsRepack             = true;
        IsSetupRepack        = repack.FileType == "setup";
        IsCloudOnly          = false;
        ShowDrivePicker      = false;
        RepackPath           = repack.FilePath;
        RepackSizeLabel      = repack.SizeLabel;
        HasMatchingRepack    = false;
        MatchingRepackLabel  = "";
        InstallStatusMessage = "";
        InstallStatusIsError = false;
        _driveInstances      = new List<LocalGameDriveEntry>();
        DriveLabels.Clear();
        HasMultipleDrives    = false;
        SelectedDriveIndex   = 0;
        ActiveDriveLabel     = "";
        ActiveDrivePath      = "";
        ActiveExeType        = "";
        IsSwitch             = false;
        SwitchMods.Clear();
        SwitchModsShown.Clear();
        HasSwitchMods        = false;
        ShowModsPanel        = false;
        SwitchModsStatus     = "";
        _steamAppId          = 0;
        IsSteamInstallable   = false;
        SteamInstallUrl      = "";
        HasSteamLaunchOption = false;
        RefreshDisplayTitleId();
        LoadReviews();
        LoadControllerProfiles();
    }

    public void LoadFromLocalRom(LocalRom rom)
    {
        SetOwnedStores(null);
        ShowSettings    = false;
        ShowModsPanel   = false;
        ShowDrivePicker = false;
        ShowInstallSourcePicker = false;
        HasEpicInstall = false;
        DownloadUrl = "";
        LudusaviSyncStatus  = "";
        IsLudusaviSyncing   = false;
        IsLudusaviRestoring = false;
        Title             = rom.Title;
        Platform          = rom.Platform;
        SetCoverIdentity();
        Genre             = "";
        CoverGradient     = "#0d1f3c,#1a3264";
        RatingStars       = "—";
        Price             = null;
        CoverUrl          = null;
        RestoreLocalCover();
        IsRom             = true;
        _databaseDescription = null;
        _databaseTitleId     = null;

        // Populate region/language metadata from the ROM file
        PopulateRegions(rom.Regions.Count > 0 ? rom.Regions : null);
        PopulateStoreUrl(null, rom.Platform, rom.TitleId);

        Description = $"ROM file  ·  {rom.SizeLabel}";

        PopulateTrailer(null);
        ExophaseUrl = null;
        Screenshots.Clear();
        HasScreenshots = false;
        PopulateAchievements(null);

        IsLocalGame          = true;
        IsInstalled          = true;   // ROM is "installed" (the file exists on disk)
        IsRepack             = false;
        IsSetupRepack        = false;
        IsCloudOnly          = false;
        ShowDrivePicker      = false;
        RepackPath           = "";
        RepackSizeLabel      = "";
        HasMatchingRepack    = false;
        MatchingRepackLabel  = "";
        InstallStatusMessage = "";

        // Store the ROM's directory as the "folder path" so the Open Folder button works
        _currentLocalRom = rom;
        ApplyRomDriveInstances(rom);
        PopulatePlaytime(rom.Platform, rom.Title);
        LoadSwitchMods();
        _steamAppId          = 0;
        IsSteamInstallable   = false;
        SteamInstallUrl      = "";
        HasSteamLaunchOption = false;
        RefreshDisplayTitleId();
        LoadReviews();
        LoadControllerProfiles();
    }


    /// <summary>
    /// Applies installation / repack state shared by <see cref="LoadFromGame"/>
    /// and <see cref="LoadFromStoreGame"/>.
    /// </summary>
    private void ApplyInstallState(LocalGame? localGame, LocalRepack? repack, LocalRom? localRom = null)
    {
        if (localGame != null)
        {
            // Game is installed on a local drive — show Play + ··· buttons
            IsInstalled     = true;
            IsRepack        = false;
            RepackPath      = "";
            RepackSizeLabel = "";
            // Show a repack-available badge when the game is installed AND a repack exists.
            HasMatchingRepack  = repack != null;
            MatchingRepackLabel = repack != null
                ? $"🗜  Repack available  ·  {repack.SizeLabel}"
                : "";

            _driveInstances = localGame.DriveInstances.Count > 0
                ? localGame.DriveInstances
                : new List<LocalGameDriveEntry>
                {
                    new LocalGameDriveEntry
                    {
                        DriveRoot      = localGame.DriveRoot,
                        FolderPath     = localGame.FolderPath,
                        ExecutablePath = localGame.ExecutablePath,
                        ExecutableType = localGame.ExecutableType,
                    }
                };

            DriveLabels.Clear();
            foreach (var d in _driveInstances)
                DriveLabels.Add(d.DriveRoot);

            HasMultipleDrives  = _driveInstances.Count > 1;
            SelectedDriveIndex = 0;
            RefreshActiveDrive();
        }
        else if (localRom != null)
        {
            // ROM file is on a local drive — show Play button using the ROM file
            IsInstalled         = true;
            IsRom               = true;
            IsRepack            = false;
            IsSetupRepack       = false;
            ShowDrivePicker     = false;
            RepackPath          = "";
            RepackSizeLabel     = "";
            HasMatchingRepack   = false;
            MatchingRepackLabel = "";

            // Build one drive entry per distinct drive root so the multi-drive switcher
            // appears when the same ROM is present on several drives.
            ApplyRomDriveInstances(localRom);
        }
        else if (repack != null)
        {
            // Repack archive available — show Install button
            IsInstalled         = false;
            IsRepack            = true;
            IsSetupRepack       = repack.FileType == "setup";
            ShowDrivePicker     = false;
            RepackPath          = repack.FilePath;
            RepackSizeLabel     = repack.SizeLabel;
            HasMatchingRepack   = false;
            MatchingRepackLabel = "";
            _driveInstances     = new List<LocalGameDriveEntry>();
            ActiveDriveLabel    = "";
            ActiveDrivePath     = "";
            ActiveExeType       = "";
        }
        else
        {
            // Neither installed nor a repack — no action buttons
            IsInstalled         = false;
            IsRepack            = false;
            IsSetupRepack       = false;
            ShowDrivePicker     = false;
            RepackPath          = "";
            RepackSizeLabel     = "";
            HasMatchingRepack   = false;
            MatchingRepackLabel = "";
            _driveInstances     = new List<LocalGameDriveEntry>();
            ActiveDriveLabel    = "";
            ActiveDrivePath     = "";
            ActiveExeType       = "";
        }
    }

    // ─────────────────────────────────────────────────────────────────────────

    partial void OnSelectedDriveIndexChanged(int value) => RefreshActiveDrive();

    // ─────────────────────────────────────────────────────────────────────────
    // Enrich a local game detail with data looked up from Games.Database
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// Called asynchronously after <see cref="LoadFromLocalGame"/> to fill in
    /// cover image, description, trailer, screenshots and achievements URL from
    /// the public Games.Database — the same data the website shows.
    /// Must be called on the UI thread.
    /// </summary>
    public void EnrichFromDatabaseGame(DatabaseGame dbGame)
    {
        _dbMods = dbGame.Mods ?? new List<GameModEntry>();
        RebuildBrowseMods();
        // Use the canonical database title (e.g. "Call of Duty: Black Ops II"
        // instead of the Windows-safe folder name "Call of Duty - Black Ops II")
        if (!string.IsNullOrEmpty(dbGame.Title))
            Title = dbGame.Title;

        if (!string.IsNullOrEmpty(dbGame.CoverUrl))
            CoverUrl = dbGame.CoverUrl;
        RestoreLocalCover();

        if (!string.IsNullOrEmpty(dbGame.Description))
        {
            _databaseDescription = dbGame.Description;
            Description          = dbGame.Description;
        }

        // Populate genre if not already set (Xbox 360 and enriched databases include this)
        if (!string.IsNullOrEmpty(dbGame.Genre) && string.IsNullOrEmpty(Genre))
            Genre = dbGame.Genre;

        // Populate release year if not already set
        if (!string.IsNullOrEmpty(dbGame.ReleaseYear) && string.IsNullOrEmpty(ReleaseYear))
            ReleaseYear = dbGame.ReleaseYear;

        // Cache the TitleID from the database so LoadSwitchMods can use it even
        // when the scanned ROM does not carry a TitleID of its own.
        if (!string.IsNullOrEmpty(dbGame.TitleId))
        {
            _databaseTitleId = dbGame.TitleId;

            // If LoadSwitchMods ran earlier (synchronously inside LoadFromLocalRom) but had
            // no TitleID at the time, re-run it now that we have one from the database.
            // This handles the common case where async enrichment completes after the initial
            // detail view is shown.
            // _ryujinxModsJsonPath is set by a successful LoadSwitchMods run; null means it
            // either hasn't run yet for a Switch game or returned early due to no TitleID.
            // The additional check on _currentLocalRom?.TitleId confirms the early-return
            // was specifically because the ROM lacked a TitleID (not a non-Switch game).
            if (IsSwitch && _ryujinxModsJsonPath == null
                         && string.IsNullOrEmpty(_currentLocalRom?.TitleId))
                LoadSwitchMods();
        }

        // Populate store URL from database (overrides any previously derived one)
        if (!string.IsNullOrEmpty(dbGame.StorePageUrl) || dbGame.AppId.HasValue || !string.IsNullOrEmpty(dbGame.TitleId))
            PopulateStoreUrl(dbGame.StorePageUrl, Platform, dbGame.TitleId ?? (dbGame.AppId.HasValue ? dbGame.AppId.Value.ToString() : null));

        PopulateTrailer(dbGame.TrailerUrl);
        ExophaseUrl = dbGame.ExophaseUrl;
        _igdbRating = dbGame.IgdbRating;
        RefreshRatingLabels();
        PopulateScreenshots(dbGame.Screenshots);
        RefreshDisplayTitleId();

        // Always fetch the full achievement template from AchievementsUrl so the detail
        // view shows the complete list.  Pass any already-unlocked achievements so their
        // state is preserved after the template replaces the partial unlocked-only list.
        if (!string.IsNullOrEmpty(dbGame.AchievementsUrl))
        {
            var knownUnlocked = Achievements.Where(a => a.IsUnlocked).ToList();
            _ = FetchAndDisplayAchievementsAsync(
                dbGame.AchievementsUrl,
                knownUnlocked.Count > 0 ? knownUnlocked : null);
        }
    }

    /// <summary>
    /// Last-resort metadata: only fills what the Game OS database (and local data) left empty, using Steam
    /// when the game has an AppId. Anything filled this way is queued so the batch job adds it to the database.
    /// </summary>
    public async System.Threading.Tasks.Task FillMissingFromSteamAsync(long appId = 0)
    {
        if (appId > 0) _steamAppId = (int)appId;
        appId = _steamAppId;
        if (appId <= 0) return;
        bool needDesc = string.IsNullOrWhiteSpace(Description) || Description.StartsWith("Installed at:", StringComparison.Ordinal);
        bool needTrailer = !HasTrailer;
        bool needAch = Achievements.Count == 0;
        if (!needDesc && !needTrailer && !needAch) return;
        string title = Title, platform = Platform;
        var info = await Services.SteamStoreService.GetAsync(appId, Services.AppSettingsService.Load().SteamApiKey).ConfigureAwait(true);
        if (info == null || Title != title || Platform != platform) return;
        bool filled = false;
        if (needDesc && string.IsNullOrWhiteSpace(_databaseDescription) && info.Description != "") { Description = info.Description; filled = true; }
        if (needTrailer && !HasTrailer && info.Trailers.Count > 0) { PopulateTrailer(info.Trailers[0].Url); filled = true; }
        if (needAch && Achievements.Count == 0 && info.Achievements.Count > 0) { PopulateAchievements(info.Achievements.ToList()); filled = true; }
        if (filled) Services.DatabaseContributionQueue.EnqueueSteamGame(appId, title);
    }

    /// <summary>
    /// Fetches the achievements JSON from the given URL (or local disk cache if
    /// available) and populates the Achievements collection.
    /// Mirrors <c>_loadAchievementsInModal</c> in script.js.
    /// </summary>
    /// <param name="url">URL of the achievements JSON in the Games.Database.</param>
    /// <param name="knownUnlocked">
    /// Optional list of already-unlocked achievements (from the user's cloud data).
    /// When provided, each fetched achievement whose ID or name matches an entry in
    /// this list will have its <c>UnlockedAt</c> stamped so the detail view shows
    /// which achievements the user has earned alongside the full template list.
    /// </param>
    /// <remarks>
    /// Marked <c>internal</c> so <see cref="MainViewModel.EnrichGameAchievementsAsync"/>
    /// can trigger achievement loading for non-PC cloud library games whose
    /// <c>AchievementsUrl</c> was not stored when the game was added to the library.
    /// </remarks>
    internal async System.Threading.Tasks.Task FetchAndDisplayAchievementsAsync(
        string url, List<Achievement>? knownUnlocked = null)
    {
        // Snapshot any achievements that are already shown as unlocked in the detail view
        // BEFORE the first await (we are still on the calling/UI thread here).  The
        // background merge below uses this list as a last-resort fallback to prevent
        // previously-unlocked achievements from reverting to "locked" after the template
        // is re-fetched — which can happen when ID/name formatting differences between
        // the emulator save file and the Games.Database template cause the primary merge
        // to miss an already-known unlock.
        string requestPlatform = Platform;
        string requestTitle    = Title;
        var currentUnlockedSnapshot = Achievements
            .Where(a => !string.IsNullOrEmpty(a.UnlockedAt))
            .Select(a => new Achievement
            {
                AchievementId = a.AchievementId,
                Name          = a.Name,
                UnlockedAt    = a.UnlockedAt,
            })
            .ToList();

        try
        {
            // Normalize GitHub blob URLs to raw content URLs so the achievements JSON
            // can be fetched directly.
            // e.g. https://github.com/Koriebonx98/Games.Database/blob/main/Data/.../Achievement.json
            //    → https://raw.githubusercontent.com/Koriebonx98/Games.Database/main/Data/.../Achievement.json
            if (url.StartsWith("https://github.com/", StringComparison.OrdinalIgnoreCase) &&
                url.Contains("/blob/", StringComparison.OrdinalIgnoreCase))
            {
                url = url
                    .Replace("https://github.com/",
                             "https://raw.githubusercontent.com/",
                             StringComparison.OrdinalIgnoreCase)
                    .Replace("/blob/", "/", StringComparison.OrdinalIgnoreCase);
            }

            if (string.Equals(Platform, "Switch", StringComparison.OrdinalIgnoreCase))
            {
                string? switchTitleId = _currentLocalRom?.TitleId ?? _databaseTitleId;
                string? validatedUrl = ResolveSwitchAchievementsUrl(url, switchTitleId, Title);
                if (string.IsNullOrEmpty(validatedUrl))
                    return;
                url = validatedUrl;
            }

            string json;

            // Resolve the best cache key: ROM titleId → database titleId → title
            string? titleId = _currentLocalRom?.TitleId ?? _databaseTitleId;
            string? cachedPath = CacheService?.GetCachedAchievementsPath(Platform, titleId, Title);

            bool preferCachedFirst = AppSettingsService.Load().PreferOfflineCachedMetadata
                && (IsInstalled || IsRom || IsLocalGame);
            if (preferCachedFirst &&
                !string.IsNullOrEmpty(cachedPath) &&
                System.IO.File.Exists(cachedPath))
            {
                DevLogService.Log($"[AchievementsCache] Preferred cached file: {cachedPath}");
                json = await System.IO.File.ReadAllTextAsync(cachedPath).ConfigureAwait(false);
            }
            else
            {
                try
                {
                    using var http = new System.Net.Http.HttpClient();
                    http.DefaultRequestHeaders.UserAgent.ParseAdd("GameOS-Launcher/2.0");
                    json = await http.GetStringAsync(url).ConfigureAwait(false);

                    if (!string.IsNullOrWhiteSpace(json) && CacheService != null)
                    {
                        try
                        {
                            string? writePath = CacheService.GetAchievementsCachePath(Platform, titleId, Title);
                            if (!string.IsNullOrEmpty(writePath))
                            {
                                var dir = System.IO.Path.GetDirectoryName(writePath);
                                if (!string.IsNullOrEmpty(dir))
                                    System.IO.Directory.CreateDirectory(dir);
                                await System.IO.File.WriteAllTextAsync(writePath, json)
                                    .ConfigureAwait(false);
                                DevLogService.Log($"[AchievementsCache] Updated cache: {writePath}");
                            }
                        }
                        catch { }
                    }
                }
                catch (Exception ex) when (ex is System.Net.Http.HttpRequestException ||
                                           ex is System.Threading.Tasks.TaskCanceledException ||
                                           ex is System.IO.IOException)
                {
                    DevLogService.Log($"[AchievementsCache] Network fetch failed ({ex.GetType().Name}): {ex.Message}");
                    if (!string.IsNullOrEmpty(cachedPath) && System.IO.File.Exists(cachedPath))
                    {
                        DevLogService.Log($"[AchievementsCache] Offline fallback: {cachedPath}");
                        json = await System.IO.File.ReadAllTextAsync(cachedPath).ConfigureAwait(false);
                    }
                    else
                    {
                        DevLogService.Log($"[AchievementsCache] No cache available for {Platform}/{titleId ?? Title}");
                        return;
                    }
                }
            }

            if (string.IsNullOrWhiteSpace(json)) return;

            var opts = new System.Text.Json.JsonSerializerOptions { PropertyNameCaseInsensitive = true };
            using var doc = System.Text.Json.JsonDocument.Parse(json);
            var root = doc.RootElement;

            // Achievements JSON can be:
            //   - a root array                       (most platforms)
            //   - { "achievements": [...] }          (Xbox / PC database format)
            //   - { "Items": [...] }                 (Switch-Achievements JSON format)
            System.Text.Json.JsonElement arr;
            if (root.ValueKind == System.Text.Json.JsonValueKind.Array)
                arr = root;
            else if (root.TryGetProperty("achievements", out var sub) && sub.ValueKind == System.Text.Json.JsonValueKind.Array)
                arr = sub;
            else if (root.TryGetProperty("Items", out var items) && items.ValueKind == System.Text.Json.JsonValueKind.Array)
                arr = items;
            else
                return;

            var list = new List<Achievement>();
            foreach (var item in arr.EnumerateArray())
            {
                string name          = TryGetStringProp(item, "name", "Name");
                string desc          = TryGetStringProp(item, "description", "Description");
                // Switch-Achievements JSON uses "UrlUnlocked" rather than "iconUrl"
                string icon          = TryGetStringProp(item, "iconUrl", "IconUrl", "UrlUnlocked");
                string achievementId = TryGetStringProp(
                    item,
                    "achievementId", "AchievementId",
                    "apiName", "ApiName",
                    "id", "Id");
                if (string.IsNullOrWhiteSpace(achievementId))
                    achievementId = name;

                if (string.IsNullOrEmpty(name)) continue;
                list.Add(new Achievement
                {
                    AchievementId = achievementId,
                    Name          = name,
                    Description   = desc,
                    IconUrl       = string.IsNullOrEmpty(icon) ? null : icon,
                });
            }

            // Merge in unlock state from the user's known-unlocked list so the full
            // template is shown with the correct earned/locked presentation.
            // Sources: Steam API (via DB), Exophase sync (via DB).
            if (knownUnlocked != null && knownUnlocked.Count > 0)
            {
                foreach (var a in list)
                {
                    var match = knownUnlocked.FirstOrDefault(u =>
                        (!string.IsNullOrEmpty(a.AchievementId) && !string.IsNullOrEmpty(u.AchievementId) &&
                         string.Equals(a.AchievementId, u.AchievementId, StringComparison.OrdinalIgnoreCase)) ||
                        string.Equals(a.Name, u.Name, StringComparison.OrdinalIgnoreCase));
                    if (match != null && !string.IsNullOrEmpty(match.UnlockedAt))
                        a.UnlockedAt = match.UnlockedAt;
                }
            }

            // PC games: also merge any achievements already unlocked on-disk via a
            // Steam emulator (Goldberg, Codex, Rune, Ali213, GBE, SSE, etc.) so the
            // list is accurate before — or without — a play session.
            if (string.Equals(Platform, "PC", StringComparison.OrdinalIgnoreCase) &&
                (_steamAppId > 0 || SteamEmuAchievementService.EnumerateEpicEmuFiles(SettingsExePath ?? "").Any()))
            {
                // Prefer the saved settings exe path; fall back to the first detected drive
                // entry so the emu scan works even before the settings panel is opened.
                string exePath = SettingsExePath ?? "";
                if (string.IsNullOrEmpty(exePath) && _driveInstances.Count > 0)
                    exePath = _driveInstances[0].ExecutablePath ?? "";

                // Fetch both the unlocked IDs and the API→displayName map in one background
                // call so we can match achievements even when the template uses sequential IDs
                // (Exophase-scraped) rather than Steam API names (Steam-scraped).
                var (emuIds, achNameMap) = await System.Threading.Tasks.Task.Run(() =>
                {
                    var ids = SteamEmuAchievementService.ReadUnlockedIds(exePath, _steamAppId);
                    var map = SteamEmuAchievementService.TryBuildAchievementNameMap(exePath, _steamAppId);
                    return (ids, map);
                }).ConfigureAwait(false);

                if (emuIds.Count > 0)
                {
                    // Sentinel timestamp: a valid ISO date that sorts below real unlock times
                    // (Steam API / Exophase timestamps) but is still treated as unlocked.
                    // NOTE: must NOT be the Unix epoch ("1970-01-01T00:00:00") because
                    // Achievement.IsUnlocked explicitly returns false for the epoch sentinel.
                    string emuFallbackTs = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ");
                    int mergedCount = 0;

                    // Ensure O(1) Contains lookups for both direct-ID matching (lines below)
                    // and the knownUnlocked cloud-record cross-check.
                    var emuIdsSet = new HashSet<string>(emuIds, StringComparer.OrdinalIgnoreCase);

                    // Pre-build a set of translated display names from the achNameMap so
                    // the name-map path is an O(1) lookup per achievement rather than
                    // O(emuIds.Count) — avoids an O(n²) inner loop.
                    var emuDisplayNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    // Pre-build a reverse map (display name → raw ID) for real-timestamp lookups.
                    var displayNameToRawId = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    foreach (var kv in achNameMap)
                    {
                        if (!string.IsNullOrEmpty(kv.Value))
                        {
                            emuDisplayNames.Add(kv.Value);
                            displayNameToRawId.TryAdd(kv.Value, kv.Key);
                        }
                    }

                    // Build a lookup from raw emu IDs → real timestamp from knownUnlocked so the
                    // direct/name-map merge paths can preserve the actual unlock time instead of
                    // using the fallback sentinel (which loses the original timestamp).
                    var emuIdToRealTs = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    if (knownUnlocked != null)
                    {
                        foreach (var u in knownUnlocked)
                        {
                            if (!u.IsUnlocked || string.IsNullOrEmpty(u.UnlockedAt)) continue;
                            if (!string.IsNullOrEmpty(u.AchievementId) && emuIdsSet.Contains(u.AchievementId))
                                emuIdToRealTs.TryAdd(u.AchievementId, u.UnlockedAt);
                            if (!string.IsNullOrEmpty(u.Name) && emuIdsSet.Contains(u.Name))
                                emuIdToRealTs.TryAdd(u.Name, u.UnlockedAt);
                        }
                    }

                    foreach (var a in list)
                    {
                        if (!string.IsNullOrEmpty(a.UnlockedAt)) continue; // already stamped

                        // Direct match: emu API name equals DB achievementId or DB name.
                        // Works when the template was scraped from Steam (API names preserved).
                        if (emuIdsSet.Contains(a.AchievementId ?? "") ||
                            emuIdsSet.Contains(a.Name ?? ""))
                        {
                            // Prefer the real timestamp from a previous session if available.
                            string? matchedId = emuIdsSet.Contains(a.AchievementId ?? "") ? a.AchievementId : a.Name;
                            a.UnlockedAt = matchedId != null && emuIdToRealTs.TryGetValue(matchedId, out var directRealTs)
                                ? directRealTs : emuFallbackTs;
                            mergedCount++;
                            continue;
                        }

                        // Name-map match: look up the DB achievement name in the pre-built set
                        // of translated display names.  This is the path taken when the template
                        // was Exophase-scraped (sequential IDs) so the raw emu ID never matches
                        // the DB achievementId.
                        if (emuDisplayNames.Contains(a.Name ?? ""))
                        {
                            // Prefer the real timestamp from a previous session if available.
                            string? rawId = displayNameToRawId.TryGetValue(a.Name ?? "", out var rid) ? rid : null;
                            a.UnlockedAt = rawId != null && emuIdToRealTs.TryGetValue(rawId, out var nameMapRealTs)
                                ? nameMapRealTs : emuFallbackTs;
                            mergedCount++;
                            continue;
                        }

                        // Also check the known-unlocked cloud list for the same achievement by
                        // raw emu ID — handles the case where a previous session saved the emu
                        // API name as the achievementId in the cloud record but the DB template
                        // uses the human-readable name as both id and name (Exophase format).
                        if (knownUnlocked != null)
                        {
                            var cloudMatch = knownUnlocked.FirstOrDefault(u =>
                                emuIdsSet.Contains(u.AchievementId ?? "") &&
                                string.Equals(u.Name, a.Name, StringComparison.OrdinalIgnoreCase));

                            // If no direct name match, try resolving the raw emu ID through the
                            // achNameMap to bridge Exophase-format templates where the cloud record
                            // stored the raw API name as both AchievementId and Name.
                            if (cloudMatch == null)
                            {
                                cloudMatch = knownUnlocked.FirstOrDefault(u =>
                                    emuIdsSet.Contains(u.AchievementId ?? "") &&
                                    achNameMap.TryGetValue(u.AchievementId ?? "", out var mappedName) &&
                                    string.Equals(mappedName, a.Name, StringComparison.OrdinalIgnoreCase));
                            }

                            if (cloudMatch != null)
                            {
                                a.UnlockedAt = !string.IsNullOrEmpty(cloudMatch.UnlockedAt)
                                    ? cloudMatch.UnlockedAt : emuFallbackTs;
                                mergedCount++;
                            }
                        }
                    }
                    DevLogService.Log(
                        $"[AchMerge] Merged {mergedCount}/{emuIds.Count} Steam emu unlock(s) into template " +
                        $"for AppId {_steamAppId} (nameMap entries: {achNameMap.Count}).");
                }
            }

            // Defensive pass: preserve any unlock that is currently shown in the detail
            // view but was NOT caught by the knownUnlocked or Steam-emu merge above.
            // This handles ID/name mismatches between the Games.Database template and the
            // emulator save format (e.g. Exophase sequential IDs vs. Steam API names) and
            // prevents achievements from flickering back to "locked" on every template refresh.
            if (currentUnlockedSnapshot.Count > 0)
            {
                foreach (var a in list)
                {
                    if (!string.IsNullOrEmpty(a.UnlockedAt)) continue;
                    var match = currentUnlockedSnapshot.FirstOrDefault(u =>
                        (!string.IsNullOrEmpty(a.AchievementId) && !string.IsNullOrEmpty(u.AchievementId) &&
                         string.Equals(a.AchievementId, u.AchievementId, StringComparison.OrdinalIgnoreCase)) ||
                        (!string.IsNullOrEmpty(a.Name) && !string.IsNullOrEmpty(u.Name) &&
                         string.Equals(a.Name, u.Name, StringComparison.OrdinalIgnoreCase)));
                    if (match != null)
                        a.UnlockedAt = match.UnlockedAt;
                }
            }

            if (list.Count > 0)
            {
                int total = list.Count;
                string snapshotPlatform = requestPlatform;
                string snapshotTitle    = requestTitle;
                Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                {
                    // Another game was opened while this fetch was in flight — drop the
                    // result so its achievements never bleed into the wrong game page.
                    if (!string.Equals(Platform, snapshotPlatform, StringComparison.Ordinal) ||
                        !string.Equals(Title, snapshotTitle, StringComparison.Ordinal))
                        return;
                    PopulateAchievements(list);
                    // Notify MainViewModel so the library card denominator can be updated
                    // (e.g. "3 / 98" instead of "3 / 3" when only unlocked were cached)
                    OnAchievementTotalLoaded?.Invoke(snapshotPlatform, snapshotTitle, total);
                });

                // Notify MainViewModel with the template-matched unlocked list so it can
                // keep libEntry.GameAchievements in sync.  This ensures the next visit to
                // game info preloads the full, correctly-mapped achievement set even when
                // the enriched title differs from the local folder name.
                if (OnAchievementsMergedAsync != null)
                {
                    var unlockedItems = list
                        .Where(a => a.IsUnlocked)
                        .Select(a => new Achievement
                        {
                            Platform      = snapshotPlatform,
                            GameTitle     = snapshotTitle,
                            AchievementId = a.AchievementId,
                            Name          = a.Name,
                            IconUrl       = a.IconUrl,
                            UnlockedAt    = a.UnlockedAt,
                        })
                        .ToList()
                        .AsReadOnly();
                    _ = System.Threading.Tasks.Task.Run(async () =>
                    {
                        try
                        {
                            await OnAchievementsMergedAsync(snapshotPlatform, snapshotTitle, unlockedItems)
                                .ConfigureAwait(false);
                        }
                        catch { /* best-effort */ }
                    });
                }

                // Mirror the full achievement list (locked + unlocked) to the per-game
                // cloud folder so the private repo matches the Steam model:
                //   Achievements/{platform}/{titleKey}/achievements.json
                //
                // Persist for all platforms (including PC) so each game has a full baseline
                // template in the private repo before per-achievement unlock deltas arrive.
                if (OnFullAchievementListReadyAsync != null)
                {
                    string snapshotTitleKey = titleId ?? Title;
                    var snapshotList = list.AsReadOnly();
                    _ = System.Threading.Tasks.Task.Run(async () =>
                    {
                        try
                        {
                            await OnFullAchievementListReadyAsync(
                                snapshotPlatform, snapshotTitleKey, snapshotTitle, snapshotList)
                                .ConfigureAwait(false);
                        }
                        catch { /* best-effort — cloud write failure must not crash the app */ }
                    });
                }
            }
        }
        catch { /* best-effort */ }
    }

    private static string? ResolveSwitchAchievementsUrl(string url, string? titleId, string title)
    {
        if (string.IsNullOrWhiteSpace(url)) return null;

        string? catalogUrl = GameCatalog.Store
            .FirstOrDefault(game =>
                string.Equals(game.Platform, "Switch", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(
                    Models.PlatformHelper.StripSpecialSymbols(game.Title),
                    Models.PlatformHelper.StripSpecialSymbols(title),
                    StringComparison.OrdinalIgnoreCase))
            ?.AchievementsUrl;

        var match = System.Text.RegularExpressions.Regex.Match(
            url,
            @"/Games/([0-9A-Fa-f]{16})/Achievement\.json(?:$|\?)",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase);

        if (!match.Success)
            return string.IsNullOrWhiteSpace(catalogUrl) ? url : catalogUrl;

        if (string.IsNullOrWhiteSpace(titleId))
            return catalogUrl;

        return string.Equals(match.Groups[1].Value, titleId, StringComparison.OrdinalIgnoreCase)
            ? url
            : catalogUrl;
    }

    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// Builds <see cref="_driveInstances"/> and <see cref="DriveLabels"/> from all paths
    /// associated with a ROM (primary <see cref="LocalRom.FilePath"/> + any
    /// <see cref="LocalRom.AdditionalPaths"/>).  One entry is created per distinct drive
    /// root so the "Available on Multiple Drives" switcher appears whenever the same ROM
    /// is present on more than one drive.  Multiple paths on the same drive (multi-disk)
    /// are intentionally collapsed into a single entry and handled separately by the ROM
    /// settings ComboBox.
    /// </summary>
    private void ApplyRomDriveInstances(LocalRom rom)
    {
        var allPaths = new List<string> { rom.FilePath };
        if (rom.AdditionalPaths != null)
            allPaths.AddRange(rom.AdditionalPaths);

        var seenDrives  = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        _driveInstances = new List<LocalGameDriveEntry>();
        foreach (var path in allPaths)
        {
            string driveRoot = System.IO.Path.GetPathRoot(path) ?? "";
            if (!seenDrives.Add(driveRoot)) continue;
            _driveInstances.Add(new LocalGameDriveEntry
            {
                DriveRoot      = driveRoot,
                FolderPath     = System.IO.Path.GetDirectoryName(path) ?? "",
                ExecutablePath = path,
                ExecutableType = rom.FileType,
            });
        }

        DriveLabels.Clear();
        foreach (var d in _driveInstances)
            DriveLabels.Add(d.DriveRoot);

        HasMultipleDrives  = _driveInstances.Count > 1;
        SelectedDriveIndex = 0;
        ActiveDriveLabel   = _driveInstances[0].DriveRoot;
        ActiveDrivePath    = _driveInstances[0].FolderPath;
        ActiveExeType      = rom.FileType.ToUpperInvariant();
    }

    private void RefreshActiveDrive()
    {
        if (_driveInstances.Count == 0) return;
        int idx = System.Math.Clamp(SelectedDriveIndex, 0, _driveInstances.Count - 1);
        var entry = _driveInstances[idx];
        ActiveDriveLabel = entry.DriveRoot;
        ActiveDrivePath  = entry.FolderPath;
        ActiveExeType    = entry.ExecutableType.ToUpperInvariant();
        // Use the real database description if available; fall back to install path
        if (!string.IsNullOrEmpty(_databaseDescription))
            Description = _databaseDescription;
        else
            Description = $"Installed at: {entry.FolderPath}";
    }

    [RelayCommand]
    private void SelectDrive(string drive)
    {
        int idx = DriveLabels.IndexOf(drive);
        if (idx >= 0) SelectedDriveIndex = idx;
    }

    private void PopulateTrailer(string? url)
    {
        TrailerUrl   = url;
        HasTrailer   = !string.IsNullOrEmpty(url);
        // Label updates based on whether it's a YouTube embed or a generic web URL
        TrailerLabel = HasTrailer
            ? (!string.IsNullOrEmpty(YoutubeVideoId) ? "▶  Watch Trailer" : "▶  Watch Trailer")
            : "▶  Watch Trailer";
    }

    /// <summary>
    /// Updates <see cref="DisplayTitleId"/> and <see cref="HasDisplayTitleId"/> from
    /// whichever identifier is available: Steam AppId &gt; platform TitleId (ROM/emulated).
    /// </summary>
    private void RefreshDisplayTitleId()
    {
        string? id = null;
        if (_steamAppId > 0)
            id = $"AppId: {_steamAppId}";
        else
        {
            var titleIds = ResolveKnownTitleIdsForCurrentGame();
            if (titleIds.Count == 1)
                id = $"TitleId: {titleIds[0]}";
            else if (titleIds.Count > 1)
                id = $"TitleIds: {string.Join(", ", titleIds)}";
        }
        DisplayTitleId    = id ?? "";
        HasDisplayTitleId = !string.IsNullOrEmpty(id);
    }

    public sealed record CaptureItem(string Path, bool IsVideo)
    {
        public bool IsImage => !IsVideo;
        public string Name => System.IO.Path.GetFileNameWithoutExtension(Path);
    }
    public ObservableCollection<CaptureItem> Captures { get; } = new();
    [ObservableProperty] private bool _hasCaptures;

    // ── Built-in capture viewer (images in an overlay, videos via the VLC overlay) ──
    [ObservableProperty, NotifyPropertyChangedFor(nameof(ViewerTitle)), NotifyPropertyChangedFor(nameof(HasViewerVideo))] private CaptureItem? _viewerItem;
    [ObservableProperty] private Avalonia.Media.Imaging.Bitmap? _viewerBitmap;
    [ObservableProperty] private bool _isCaptureViewerOpen;
    [ObservableProperty] private bool _isCaptureMenuOpen;
    [ObservableProperty, NotifyPropertyChangedFor(nameof(IsShareSelected)), NotifyPropertyChangedFor(nameof(IsDeleteSelected))] private int _captureMenuIndex;
    [ObservableProperty, NotifyPropertyChangedFor(nameof(DeleteLabel))] private bool _deleteArmed;
    [ObservableProperty] private string _captureStatus = "";

    public string ViewerTitle => ViewerItem == null ? "" : ViewerItem.Name;
    public bool HasViewerVideo => ViewerItem is { IsVideo: true };
    public bool IsShareSelected => CaptureMenuIndex == 0;
    public bool IsDeleteSelected => CaptureMenuIndex == 1;
    public string DeleteLabel => DeleteArmed ? "🗑  Press again to confirm" : "🗑  Delete";

    /// <summary>Set by the view: plays a video inside the built-in VLC overlay.</summary>
    public System.Action<string>? PlayVideoFileRequested { get; set; }
    /// <summary>Set by the view: stops/closes the VLC overlay (releases the file handle).</summary>
    public System.Action? StopVideoRequested { get; set; }
    /// <summary>Set by the view: shares a capture (clipboard).</summary>
    public System.Func<string, System.Threading.Tasks.Task<string>>? ShareCaptureRequested { get; set; }

    partial void OnIsCaptureMenuOpenChanged(bool value) { CaptureMenuIndex = 0; DeleteArmed = false; }

    [RelayCommand]
    private void OpenCapture(CaptureItem? item)
    {
        if (item == null || !File.Exists(item.Path)) return;
        CaptureStatus = "";
        IsCaptureMenuOpen = false;
        ViewerItem = item;
        if (item.IsVideo) { PlayVideoFileRequested?.Invoke(item.Path); return; }
        ShowViewerImage(item);
    }

    private void ShowViewerImage(CaptureItem item)
    {
        var old = ViewerBitmap;
        try
        {
            using var fs = File.OpenRead(item.Path);
            ViewerBitmap = new Avalonia.Media.Imaging.Bitmap(fs);
        }
        catch { ViewerBitmap = null; }
        old?.Dispose();
        ViewerItem = item;
        IsCaptureViewerOpen = true;
    }

    /// <summary>Closes the capture menu first, then the viewer. Returns false when nothing was open.</summary>
    public bool CloseCaptureViewer()
    {
        if (IsCaptureMenuOpen) { IsCaptureMenuOpen = false; return true; }
        if (!IsCaptureViewerOpen && !(HasViewerVideo && IsVlcPlayerOpen)) return false;
        if (HasViewerVideo) StopVideoRequested?.Invoke();
        IsCaptureViewerOpen = false;
        var old = ViewerBitmap;
        ViewerBitmap = null;
        old?.Dispose();
        ViewerItem = null;
        return true;
    }

    [RelayCommand] private void CloseViewer() => CloseCaptureViewer();

    [RelayCommand] private void ToggleCaptureMenu() => IsCaptureMenuOpen = !IsCaptureMenuOpen;

    private void StepViewer(int delta)
    {
        var images = Captures.Where(c => c.IsImage).ToList();
        int i = images.FindIndex(c => c.Path == ViewerItem?.Path);
        if (i < 0 || images.Count < 2) return;
        ShowViewerImage(images[(i + delta + images.Count) % images.Count]);
    }

    [RelayCommand]
    private async System.Threading.Tasks.Task ShareCapture()
    {
        if (ViewerItem == null || ShareCaptureRequested == null) return;
        CaptureStatus = await ShareCaptureRequested(ViewerItem.Path);
        IsCaptureMenuOpen = false;
    }

    [RelayCommand]
    private void DeleteCapture()
    {
        var item = ViewerItem;
        if (item == null) return;
        if (!DeleteArmed) { DeleteArmed = true; return; }
        var images = Captures.Where(c => c.IsImage).ToList();
        int idx = images.FindIndex(c => c.Path == item.Path);
        if (item.IsVideo) StopVideoRequested?.Invoke();
        try { File.Delete(item.Path); }
        catch (Exception ex) { CaptureStatus = "Couldn't delete: " + ex.Message; DeleteArmed = false; return; }
        Captures.Remove(item);
        HasCaptures = Captures.Count > 0;
        IsCaptureMenuOpen = false;
        CaptureStatus = "Deleted";
        var next = item.IsImage ? Captures.Where(c => c.IsImage).ElementAtOrDefault(Math.Min(Math.Max(idx, 0), Math.Max(images.Count - 2, 0))) : null;
        if (next != null) ShowViewerImage(next);
        else CloseCaptureViewer();
    }

    /// <summary>Routes a keyboard / controller key to the capture viewer (B/Esc close, X menu). True when consumed.</summary>
    public bool HandleViewerKey(Avalonia.Input.Key key)
    {
        if (!IsCaptureViewerOpen && !(HasViewerVideo && IsVlcPlayerOpen)) return false;
        switch (key)
        {
            case Avalonia.Input.Key.Escape: case Avalonia.Input.Key.B: case Avalonia.Input.Key.BrowserBack:
                CloseCaptureViewer(); break;
            case Avalonia.Input.Key.X:
                ToggleCaptureMenu(); break;
            case Avalonia.Input.Key.Up when IsCaptureMenuOpen: CaptureMenuIndex = 0; DeleteArmed = false; break;
            case Avalonia.Input.Key.Down when IsCaptureMenuOpen: CaptureMenuIndex = 1; DeleteArmed = false; break;
            case Avalonia.Input.Key.Enter when IsCaptureMenuOpen:
                if (CaptureMenuIndex == 0) _ = ShareCapture(); else DeleteCapture();
                break;
            case Avalonia.Input.Key.Left when !IsCaptureMenuOpen && IsCaptureViewerOpen: StepViewer(-1); break;
            case Avalonia.Input.Key.Right when !IsCaptureMenuOpen && IsCaptureViewerOpen: StepViewer(1); break;
        }
        // Video: let VLC keys (space etc.) through only when no menu; otherwise everything is consumed.
        return true;
    }

    /// <summary>Loads this game's own screenshots / recordings from the Media location.</summary>
    private void LoadCaptures()
    {
        Captures.Clear();
        try
        {
            string dir = Services.CaptureService.GameFolder(Platform, Title);
            if (Directory.Exists(dir))
                foreach (var f in Directory.EnumerateFiles(dir).OrderByDescending(f => f))
                {
                    string ext = System.IO.Path.GetExtension(f).ToLowerInvariant();
                    if (ext is ".png" or ".jpg" or ".jpeg") Captures.Add(new CaptureItem(f, false));
                    else if (ext is ".mp4" or ".mkv" or ".webm") Captures.Add(new CaptureItem(f, true));
                }
        }
        catch { /* best-effort */ }
        HasCaptures = Captures.Count > 0;
    }

    private void PopulateScreenshots(List<string>? shots)
    {
        LoadCaptures();
        Screenshots.Clear();
        if (shots != null)
            foreach (var s in shots) Screenshots.Add(s);
        HasScreenshots = Screenshots.Count > 0;
    }

    /// <summary>
    /// Loads per-game playtime and updates the display label.
    /// Takes the maximum of locally-stored sessions and <paramref name="externalMinutes"/>
    /// (e.g. Steam API playtime) so the displayed value is never lower than what the
    /// external source reports even before a MergeExternalMinutes write completes.
    /// </summary>
    private void PopulatePlaytime(string platform, string title, int externalMinutes = 0)
    {
        int localMinutes = PlaytimeService.GetTotalMinutes(platform, title);
        int minutes = Math.Max(localMinutes, externalMinutes);
        if (minutes <= 0)
        {
            PlaytimeLabel = "";
            HasPlaytime   = false;
            return;
        }

        if (minutes < 60)
        {
            PlaytimeLabel = $"{minutes}m played";
        }
        else
        {
            int days  = minutes / 1440;
            int hours = (minutes % 1440) / 60;
            int mins  = minutes % 60;
            if (days > 0)
                PlaytimeLabel = mins > 0
                    ? $"{days}d {hours}h {mins}m played"
                    : $"{days}d {hours}h played";
            else
                PlaytimeLabel = mins > 0
                    ? $"{hours}h {mins}m played"
                    : $"{hours}h played";
        }
        HasPlaytime = true;
    }

    internal void PopulateAchievements(List<Achievement>? achievements)
    {
        Achievements.Clear();
        if (achievements != null)
        {
            // Sort: unlocked achievements first (most recently unlocked at top),
            // then locked achievements in their original order.
            // Parse UnlockedAt once per item to avoid repeated parsing during sort.
            var sorted = achievements
                .Select(a =>
                {
                    var dt = a.IsUnlocked &&
                             DateTime.TryParse(a.UnlockedAt, null,
                                 System.Globalization.DateTimeStyles.RoundtripKind, out var parsed)
                             ? parsed : DateTime.MinValue;
                    return (Achievement: a, Dt: dt);
                })
                .OrderByDescending(x => x.Achievement.IsUnlocked)
                .ThenByDescending(x => x.Dt)
                .Select(x => x.Achievement);
            foreach (var a in sorted) Achievements.Add(a);
        }
        HasAchievements   = Achievements.Count > 0;
        int unlockedCount = Achievements.Count(a => a.IsUnlocked);
        ShowAllAchievements = false;
        AchievementsLabel = HasAchievements
            ? $"🏆  Achievements  ({unlockedCount} / {Achievements.Count})"
            : "🏆  Achievements";
        RefreshVisibleAchievements();
    }

    private void RefreshVisibleAchievements()
    {
        VisibleAchievements.Clear();
        // Always show unlocked achievements first (most recent on top) so live unlocks
        // that mutate existing entries are reflected in both order and count label.
        var ordered = Achievements
            .Select(a => (Achievement: a,
                          Dt: a.IsUnlocked &&
                              DateTime.TryParse(a.UnlockedAt, null,
                                  System.Globalization.DateTimeStyles.RoundtripKind, out var parsed)
                              ? parsed : DateTime.MinValue))
            .OrderByDescending(x => x.Achievement.IsUnlocked)
            .ThenByDescending(x => x.Dt)
            .Select(x => x.Achievement);
        var source = ShowAllAchievements
            ? ordered
            : ordered.Take(AchievementsPreviewCount);
        foreach (var a in source)
            VisibleAchievements.Add(a);
        HasMoreAchievements = Achievements.Count > AchievementsPreviewCount;
        CardAchievements.Clear();
        foreach (var a in ordered.Take(5))
            CardAchievements.Add(a);
        int unlocked = Achievements.Count(a => a.IsUnlocked);
        AchievementPercent = Achievements.Count == 0 ? 0 : (int)Math.Round(100.0 * unlocked / Achievements.Count);
        AchievementProgressText = $"{unlocked} / {Achievements.Count}  ·  {AchievementPercent}%";
        if (HasAchievements)
            AchievementsLabel = $"🏆  Achievements  ({Achievements.Count(a => a.IsUnlocked)} / {Achievements.Count})";
    }

    private void PopulateRegions(List<string>? regions)
    {
        if (regions != null && regions.Count > 0)
        {
            RegionsLabel = string.Join(" · ", regions);
            HasRegions   = true;
        }
        else
        {
            RegionsLabel = "";
            HasRegions   = false;
        }
    }

    /// <summary>
    /// Builds the store page URL based on the platform, app ID, or title ID.
    /// Platform → URL format:
    ///   PC (Steam): https://store.steampowered.com/app/{AppId}/
    ///   PS3/PS4:    https://store.playstation.com/en-gb/product/{TitleId}
    ///   Switch:     https://www.nintendo.com/search/#q={title}
    ///   Xbox 360:   https://marketplace.xbox.com/en-US/Product/{TitleId}
    /// </summary>
    private void PopulateStoreUrl(string? explicitUrl, string platform, string? idHint)
    {
        string? url = explicitUrl;

        if (string.IsNullOrEmpty(url))
        {
            bool isPlayStation = platform is "PS3" or "PS4" or "PS5";
            bool isXbox        = platform is "Xbox 360" or "Xbox One";

            if (!string.IsNullOrEmpty(idHint))
            {
                if (string.Equals(platform, "PC", StringComparison.OrdinalIgnoreCase))
                {
                    // idHint is AppId (Steam)
                    if (long.TryParse(idHint, out long appId) && appId > 0)
                        url = $"https://store.steampowered.com/app/{appId}/";
                }
                else if (isPlayStation)
                {
                    url = $"https://store.playstation.com/en-gb/product/{idHint}";
                }
                else if (isXbox)
                {
                    url = $"https://www.xbox.com/en-GB/search?q={Uri.EscapeDataString(Title)}";
                }
            }

            if (string.IsNullOrEmpty(url))
            {
                // Fallback: search by title on the platform's storefront
                if (!string.IsNullOrEmpty(Title))
                {
                    if (string.Equals(platform, "Switch", StringComparison.OrdinalIgnoreCase))
                        url = $"https://www.nintendo.com/search/#q={Uri.EscapeDataString(Title)}";
                    else if (isXbox)
                        url = $"https://www.xbox.com/en-GB/search?q={Uri.EscapeDataString(Title)}";
                }
            }
        }

        StorePageUrl   = url;
        HasStoreUrl    = !string.IsNullOrEmpty(url);
        StoreButtonLabel = platform switch
        {
            "PC"                => "🎮  View on Steam",
            "PS3" or "PS4" or "PS5" => "🛒  PlayStation Store",
            "Switch"            => "🛒  Nintendo eShop",
            "Xbox 360" or "Xbox One" => "🛒  Xbox Store",
            _                   => "🛒  View in Store",
        };
    }

    /// <summary>
    /// Returns the string value of the first matching property from an element,
    /// trying each key in order (case-sensitive).  Returns "" when none match.
    /// </summary>
    private static string TryGetStringProp(System.Text.Json.JsonElement el, params string[] keys)
    {
        foreach (var key in keys)
        {
            if (el.TryGetProperty(key, out var val))
                return val.GetString() ?? "";
        }
        return "";
    }

    private static string NormalizeAchievementLookupKey(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return "";

        string normalized = value.Trim().ToLowerInvariant();
        normalized = _achievementLookupPrefixRegex.Replace(normalized, "");
        normalized = _achievementLookupNonAlnumRegex.Replace(normalized, "");
        return normalized;
    }

    private static IEnumerable<string> EnumerateDistinctAchievementKeys(params string?[] values)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var value in values)
        {
            if (string.IsNullOrWhiteSpace(value))
                continue;
            if (seen.Add(value))
                yield return value;
        }
    }

    private string? ResolveEmulatorSavePathOverride(string? titleId)
    {
        var emuSettings = EmulatorSettingsService.Load(Platform);

        // DuckStation (PS1) resolves the memcard by game title rather than TitleId
        // (path: memcards/{gameTitle}.mcd).  Allow empty/null titleId through to
        // EmulatorSavePathResolver so it can use the Title property to find the
        // correct .mcd file instead of returning null here prematurely.
        bool isDuckStation = string.Equals(Platform, "PS1", StringComparison.OrdinalIgnoreCase)
            || (emuSettings.EmulatorName ?? "").Contains("duckstation", StringComparison.OrdinalIgnoreCase);

        if (string.IsNullOrWhiteSpace(titleId) && !isDuckStation)
            return null;

        string saveRoot = !string.IsNullOrWhiteSpace(emuSettings.SaveDataPath)
            ? emuSettings.SaveDataPath
            // Xbox 360 setups often only configure the emulator executable path.
            // See EmulatorSavePathResolver.NormalizeSaveRoot (called by Resolve),
            // which converts executable paths to their containing directory.
            : emuSettings.EmulatorPath;

        // Use RPCS3 profile ID when set; for Xbox 360 use the Xenia profile ID.
        string? profileId = !string.IsNullOrWhiteSpace(emuSettings.Rpcs3ProfileId)
            ? emuSettings.Rpcs3ProfileId
            : emuSettings.XeniaProfileId;

        return EmulatorSavePathResolver.Resolve(
            Platform,
            emuSettings.EmulatorName,
            saveRoot,
            titleId,
            profileId,
            Title);
    }

    private List<string> ResolveKnownTitleIdsForCurrentGame()
    {
        var titleIds = new List<string>();

        void Add(string? value)
        {
            if (string.IsNullOrWhiteSpace(value)) return;
            string normalized = value.Trim().ToUpperInvariant();
            if (!titleIds.Contains(normalized, StringComparer.OrdinalIgnoreCase))
                titleIds.Add(normalized);
        }

        Add(CurrentTitleId);

        if (string.Equals(Platform, "Xbox 360", StringComparison.OrdinalIgnoreCase) &&
            !string.IsNullOrWhiteSpace(Title))
        {
            foreach (string cachedTitleId in Services.GitHubDataService.TryGetTitleIdsFromLocalCache(Platform, Title))
                Add(cachedTitleId);
        }

        return titleIds;
    }

    private string? ResolveBestEmulatorSavePathOverrideForBackup(IReadOnlyList<string> preferredTitleIds)
    {
        string? custom = Services.GameSettingsService.Load(Title).CustomSavePath;
        if (!string.IsNullOrWhiteSpace(custom) && (Directory.Exists(custom) || File.Exists(custom)))
            return custom;

        if (preferredTitleIds.Count == 0)
            return ResolveEmulatorSavePathOverride(CurrentTitleId);

        string? fallbackPath = null;

        foreach (string titleId in preferredTitleIds)
        {
            string? candidatePath = ResolveEmulatorSavePathOverride(titleId);
            if (string.IsNullOrWhiteSpace(candidatePath))
                continue;

            fallbackPath ??= candidatePath;
            if (Directory.Exists(candidatePath) || File.Exists(candidatePath))
                return candidatePath;
        }

        return fallbackPath;
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Nintendo Switch Ryujinx mod management
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>Opens the mods management panel so the user can enable/disable mods.</summary>
    [RelayCommand]
    private void OpenModsPanel()
    {
        // Reload mods each time the panel is opened so that newly added mods are shown
        // without requiring the user to navigate away and back.
        LoadSwitchMods();
        ShowModsPanel = true;
    }

    /// <summary>Closes the mods management panel.</summary>
    [RelayCommand]
    private void CloseModsPanel()
    {
        ShowModsPanel    = false;
        SwitchModsStatus = "";
    }

    /// <summary>
    /// Loads Ryujinx mods for the current Switch game from its <c>mods.json</c>.
    /// Silently clears the mods collection for non-Switch games or when no TitleID
    /// is available.
    /// </summary>
    private void LoadSwitchMods()
    {
        SwitchMods.Clear();
        SwitchModsShown.Clear();
        HasSwitchMods           = false;
        ModsJsonExistsButEmpty  = false;
        ShowModsPanel           = false;
        SwitchModsStatus        = "";
        SwitchModsJsonPath      = "";
        _ryujinxModsJsonPath    = null;

        IsSwitch = string.Equals(Platform, "Switch", StringComparison.OrdinalIgnoreCase);
        RefreshPs2Recomp();
        _ = LoadSwitchRepoModsAsync();
        if (!IsSwitch) return;

        // Resolve TitleID using a three-tier fallback:
        //   1. TitleID embedded in the scanned ROM file itself (most precise)
        //   2. TitleID cached from EnrichFromDatabaseGame (set when async enrichment ran first)
        //   3. Synchronous lookup from the local GamesDbCache/Switch.json — always prefers
        //      the locally-downloaded file so mods work even without a network round-trip.
        string? titleId = _currentLocalRom?.TitleId;

        if (string.IsNullOrEmpty(titleId))
            titleId = _databaseTitleId;

        if (string.IsNullOrEmpty(titleId) && !string.IsNullOrEmpty(Title))
            titleId = Services.GitHubDataService.TryGetTitleIdFromLocalCache("Switch", Title);

        if (string.IsNullOrEmpty(titleId)) return;

        // Guard: Switch TitleIDs are always exactly 16 hexadecimal characters.
        // Any other value (e.g. a RAWG database "id" such as "1222700") must not
        // be used as a folder name or mods.json path.
        if (!_switchTitleIdValidationRegex.IsMatch(titleId))
            return;

        // Locate the Ryujinx executable from the configured emulator for Switch
        var emuSettings = Services.EmulatorSettingsService.Load("Switch");
        if (string.IsNullOrEmpty(emuSettings.EmulatorPath)) return;

        // Only apply logic when the configured emulator is actually Ryujinx
        string exeName = System.IO.Path.GetFileNameWithoutExtension(emuSettings.EmulatorPath)
                         .ToLowerInvariant();
        if (!exeName.Contains("ryujinx")) return;

        // Try to find an existing mods.json; fall back to the default creation path so
        // the panel has a valid target even before the file is first created.
        string? modsJsonPath = Services.RyujinxModService.FindModsJson(emuSettings.EmulatorPath, titleId)
                               ?? Services.RyujinxModService.GetDefaultModsJsonPath(emuSettings.EmulatorPath, titleId);

        _ryujinxModsJsonPath = modsJsonPath;
        SwitchModsJsonPath   = modsJsonPath ?? "";

        if (!System.IO.File.Exists(modsJsonPath))
        {
            // File not yet created — show the "no mods.json" empty state.
            // _ryujinxModsJsonPath is already set so OpenSwitchModsFolder / SaveMods
            // know where to write when the user clicks "Open Mods Folder".
            return;
        }

        var mods = Services.RyujinxModService.LoadMods(modsJsonPath);
        foreach (var mod in mods)
            SwitchMods.Add(new RyujinxModVm { Name = mod.Name, Path = mod.Path, Enabled = mod.Enabled });

        HasSwitchMods          = SwitchMods.Count > 0;
        RefreshSwitchModsShown();
        // ModsJsonExistsButEmpty = file was found but contained no mod entries.
        ModsJsonExistsButEmpty = !HasSwitchMods;
    }

    /// <summary>Loads this game's mods from the Game OS Switch mods repository into the Browse list.</summary>
    private async System.Threading.Tasks.Task LoadSwitchRepoModsAsync()
    {
        int gen = ++_switchRepoGeneration;
        if (!IsSwitch || string.IsNullOrEmpty(Title))
        {
            if (_switchRepoMods.Count > 0 || _switchRepoModTypes.Count > 0)
            {
                _switchRepoMods = new();
                _switchRepoModTypes = new();
                RebuildBrowseMods();
            }
            return;
        }
        string title = Title;
        string? tid = _currentLocalRom?.TitleId ?? _databaseTitleId
                      ?? Services.GitHubDataService.TryGetTitleIdFromLocalCache("Switch", title);
        try
        {
            var mods = await Services.SwitchModRepoService.GetModsAsync(title, tid);
            var modTypes = await Services.SwitchModRepoService.GetModTypesAsync(title, tid);
            if (gen != _switchRepoGeneration) return;
            _switchRepoModTypes = modTypes;
            _switchRepoMods = mods.Select(m => new GameModEntry
            {
                Name = m.Name,
                Url = m.DownloadUrl,
                Description = (m.Category.Length > 0 ? m.Category + " · " : "") + "Game OS Switch mods database.",
                Genres = new[] { "Game OS", m.Group, m.Subject }.Where(g => g.Length > 0).Distinct().ToList(),
                IconUrl = m.IconUrl,
                Group = m.Group,
                InstallFolders = m.Path.Split('/').Skip(1).SkipLast(1).ToList(),
                IsSwitchRepoMod = true,
            }).ToList();
            RebuildBrowseMods();
        }
        catch { /* best-effort */ }
    }

    /// <summary>Toggles the enabled state of a Ryujinx mod and persists the change to <c>mods.json</c>.</summary>
    [RelayCommand]
    private void ToggleSwitchMod(RyujinxModVm? mod)
    {
        if (mod == null || string.IsNullOrEmpty(_ryujinxModsJsonPath)) return;

        mod.Enabled = !mod.Enabled;

        // Persist all mods back to mods.json
        var modList = SwitchMods.Select(m => new GameLauncher.Models.RyujinxMod
        {
            Name    = m.Name,
            Path    = m.Path,
            Enabled = m.Enabled,
        }).ToList();

        try
        {
            Services.RyujinxModService.SaveMods(_ryujinxModsJsonPath, modList);
            SwitchModsStatus = "✓  Mod settings saved.";
        }
        catch (Exception ex)
        {
            SwitchModsStatus = $"Failed to save: {ex.Message}";
        }
    }

    /// <summary>
    /// Opens the Ryujinx mods folder for the current Switch game in the system file manager.
    /// Uses the same emulator exe path stored in Settings → Switch to derive the folder,
    /// creates it together with an empty <c>mods.json</c> on first use, then opens the
    /// directory exactly the way the "Open ROM Folder" button opens <see cref="ActiveDrivePath"/>.
    /// Path: <c>{ryujinxDir}\portable\games\{titleId}\</c> (portable mode) or
    /// <c>%APPDATA%\Ryujinx\games\{titleId}\</c> (standard mode).
    /// </summary>
    [RelayCommand]
    private void OpenSwitchModsFolder()
    {
        // ── 1. Resolve the mods.json path ────────────────────────────────────
        // Prefer the path already computed by LoadSwitchMods; fall back to
        // deriving it fresh from the emulator settings + titleId.
        string? modsJsonPath = _ryujinxModsJsonPath;

        if (string.IsNullOrEmpty(modsJsonPath))
        {
            string? titleId = _currentLocalRom?.TitleId;

            if (string.IsNullOrEmpty(titleId))
                titleId = _databaseTitleId;

            if (string.IsNullOrEmpty(titleId) && !string.IsNullOrEmpty(Title))
                titleId = Services.GitHubDataService.TryGetTitleIdFromLocalCache("Switch", Title);

            if (string.IsNullOrEmpty(titleId))
            {
                SwitchModsStatus = "⚠  No TitleID found for this game.";
                return;
            }

            var emuSettings = Services.EmulatorSettingsService.Load("Switch");
            if (string.IsNullOrEmpty(emuSettings.EmulatorPath))
            {
                SwitchModsStatus = "⚠  Ryujinx path not configured — set it in Settings.";
                return;
            }

            modsJsonPath = Services.RyujinxModService.GetDefaultModsJsonPath(emuSettings.EmulatorPath, titleId);
        }

        string modsDir = System.IO.Path.GetDirectoryName(modsJsonPath) ?? "";
        if (string.IsNullOrEmpty(modsDir))
        {
            SwitchModsStatus = "⚠  Could not determine the mods folder path.";
            return;
        }

        // ── 2. Create folder + empty mods.json on first use ──────────────────
        try
        {
            Directory.CreateDirectory(modsDir);

            if (!File.Exists(modsJsonPath))
                Services.RyujinxModService.SaveMods(modsJsonPath,
                    new System.Collections.Generic.List<GameLauncher.Models.RyujinxMod>());
        }
        catch (Exception ex)
        {
            SwitchModsStatus = $"⚠  Could not create mods folder: {ex.Message}";
            return;
        }

        // ── 3. Reload panel state ─────────────────────────────────────────────
        LoadSwitchMods();
        ShowModsPanel = true;

        // ── 4. Open the folder — same as OpenGameFolder opens ActiveDrivePath ─
        OpenWithSystem(modsDir);
    }
}

/// <summary>
/// A single row in the controller button mapping editor.
/// Each row represents one controller button (e.g. A, B, X, Y, DPadUp, LB…)
/// with editable Press and Hold action strings matching the Game.OS.Input format:
///   "Empty"           — do nothing
///   "Pad:B"           — remap this button to Xbox button B inside the game (needs the online helper)
///   "Key:Enter"       — send keystroke (combos: "Key:Ctrl+Alt+Del")
///   "Mouse:LeftClick" — mouse click
///   "Media:PlayPause" — media key
/// </summary>
public sealed class ButtonMappingRowVm : CommunityToolkit.Mvvm.ComponentModel.ObservableObject
{
    private string _pressAction;
    private string _holdAction;

    public ButtonMappingRowVm(string buttonName, string pressAction, string holdAction)
    {
        ButtonName   = buttonName;
        _pressAction = pressAction;
        _holdAction  = holdAction;
    }

    public string ButtonName { get; }

    public string PressAction
    {
        get => _pressAction;
        set => SetProperty(ref _pressAction, value);
    }

    public string HoldAction
    {
        get => _holdAction;
        set => SetProperty(ref _holdAction, value);
    }

    /// <summary>Friendly display name with icon hint shown in the editor header row.</summary>
    public string DisplayName => ButtonName switch
    {
        "A"              => "🅐  A (Cross / A-button)",
        "B"              => "🅑  B (Circle / B-button)",
        "X"              => "🅧  X (Square / X-button)",
        "Y"              => "🅨  Y (Triangle / Y-button)",
        "DPadUp"         => "⬆  D-Pad Up",
        "DPadDown"       => "⬇  D-Pad Down",
        "DPadLeft"       => "⬅  D-Pad Left",
        "DPadRight"      => "➡  D-Pad Right",
        "LeftShoulder"   => "◀  LB / L1",
        "RightShoulder"  => "▶  RB / R1",
        "LeftTrigger"    => "◁  LT / L2",
        "RightTrigger"   => "▷  RT / R2",
        "LeftThumb"      => "🕹  Left Stick Click",
        "RightThumb"     => "🕹  Right Stick Click",
        "Start"          => "☰  Start / Menu",
        "Back"           => "⟨  Back / Select",
        _                => ButtonName,
    };
}

/// <summary>A store a game is owned on, with its brand icon.</summary>
public sealed class StoreChipVm
{
    public StoreChipVm(string name) { Name = name; }
    public string Name { get; }
    public Avalonia.Media.Geometry? Icon  => Services.PlatformIcons.GeometryFor(Name);
    public Avalonia.Media.IBrush?   Brush => Services.PlatformIcons.BrushFor(Name);
    public bool HasIcon => Icon != null;
}

/// <summary>A picture choice in the "Wrong picture" report.</summary>
public sealed partial class AchMatchVm : ObservableObject
{
    public Services.AchievementSourceMatch Match { get; }
    public string Name => Match.Name;
    public string Caption => Match.Source;
    public string ThumbUrl => Match.ThumbUrl;
    public System.Windows.Input.ICommand ChooseCommand { get; }
    [ObservableProperty] private bool _isSelected;

    public AchMatchVm(Services.AchievementSourceMatch m, Action<AchMatchVm> onChosen)
    {
        Match = m;
        ChooseCommand = new RelayCommand(() => onChosen(this));
    }
}

public sealed partial class PictureChoiceVm : ObservableObject
{
    public string Url { get; }
    public string ThumbUrl { get; }
    public string Caption { get; }
    public double TileWidth { get; } = 100;
    public double TileHeight { get; } = 140;
    public System.Windows.Input.ICommand ChooseCommand { get; }
    [ObservableProperty] private bool _isSelected;

    public PictureChoiceVm(Services.PictureOption o, Action<PictureChoiceVm> onChosen)
    {
        Url = o.Url; ThumbUrl = o.ThumbUrl;
        Caption = o.Author == "" ? o.Source : $"{o.Source} · {o.Author}";
        ChooseCommand = new RelayCommand(() => onChosen(this));
    }

    public PictureChoiceVm(Services.TrailerOption t, Action<PictureChoiceVm> onChosen)
    {
        Url = t.Url; ThumbUrl = t.ThumbUrl; Caption = $"{t.Source} · {t.Title}";
        TileWidth = 160; TileHeight = 90;
        ChooseCommand = new RelayCommand(() => onChosen(this));
    }
}
