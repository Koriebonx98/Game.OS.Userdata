using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.ComponentModel;
using System.Linq;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using GameLauncher;
using GameLauncher.Models;
using GameLauncher.Services;

namespace GameLauncher.ViewModels;

public partial class LibraryViewModel : ViewModelBase
{
    private List<Game> _allGames = new();
    private List<LocalGame>   _allLocalGames  = new();
    private List<LocalRepack> _allRepacks     = new();
    private List<LocalRom>    _allRoms        = new();

    // ── Unified "My Games" list (LocalGames + Repacks + ROMs) ─────────────
    private List<LocalGameCardVm> _allMyGames = new();

    /// <summary>Selected Games page layout ("Default" or "PS5"); pushed from Settings by MainViewModel.</summary>
    [ObservableProperty] private string _gamesTheme = "Default";
    public bool IsPs5GamesLib     => string.Equals(GamesTheme, "PS5", System.StringComparison.OrdinalIgnoreCase);
    public bool IsWiiGamesLib     => string.Equals(GamesTheme, "Wii", System.StringComparison.OrdinalIgnoreCase);
    public bool IsSwitchGamesLib  => string.Equals(GamesTheme, "Switch", System.StringComparison.OrdinalIgnoreCase);
    public bool IsSteamGamesLib   => string.Equals(GamesTheme, "SteamBPM", System.StringComparison.OrdinalIgnoreCase);
    public bool IsPs6GamesLib     => string.Equals(GamesTheme, "PS6", System.StringComparison.OrdinalIgnoreCase);
    public bool IsXbOneGamesLib   => string.Equals(GamesTheme, "XBOne", System.StringComparison.OrdinalIgnoreCase);
    public bool IsDefaultGamesLib => !IsPs5GamesLib && !IsWiiGamesLib && !IsSwitchGamesLib && !IsSteamGamesLib && !IsXbOneGamesLib && !IsPs6GamesLib;

    /// <summary>Slides back to the dashboard (the Wii Games page's left arrow); wired by MainViewModel.</summary>
    public Action? OnBackToDashboard { get; set; }
    [RelayCommand] private void BackToDashboard() => OnBackToDashboard?.Invoke();

    partial void OnGamesThemeChanged(string value)
    {
        OnPropertyChanged(nameof(IsPs5GamesLib));
        OnPropertyChanged(nameof(IsWiiGamesLib));
        OnPropertyChanged(nameof(IsSwitchGamesLib));
        OnPropertyChanged(nameof(IsSteamGamesLib));
        OnPropertyChanged(nameof(IsXbOneGamesLib));
        OnPropertyChanged(nameof(IsPs6GamesLib));
        OnPropertyChanged(nameof(IsDefaultGamesLib));
    }

    /// <summary>On-screen keyboard style ("Default" or "PS5"); pushed from Settings.</summary>
    [ObservableProperty] private string _keyboardTheme = "Default";
    public bool IsPs5Keyboard     => string.Equals(KeyboardTheme, "PS5", System.StringComparison.OrdinalIgnoreCase);
    public bool IsXbOneKeyboard   => string.Equals(KeyboardTheme, "XBOne", System.StringComparison.OrdinalIgnoreCase);
    public bool IsDefaultKeyboard => !IsPs5Keyboard && !IsXbOneKeyboard;
    partial void OnKeyboardThemeChanged(string value)
    {
        OnPropertyChanged(nameof(IsPs5Keyboard));
        OnPropertyChanged(nameof(IsXbOneKeyboard));
        OnPropertyChanged(nameof(IsDefaultKeyboard));
    }

    [ObservableProperty] private string _filterPlatform = "All";
    [ObservableProperty] private string _searchText = "";
    [ObservableProperty] private int    _totalGames;
    /// <summary>
    /// Install-status filter: "All" (default), "Installed" (only locally-installed games),
    /// or "Not Installed" (only cloud/Steam games without a local copy).
    /// </summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsInstallFilterAll))]
    [NotifyPropertyChangedFor(nameof(IsInstallFilterInstalled))]
    [NotifyPropertyChangedFor(nameof(IsInstallFilterNotInstalled))]
    private string _filterInstallStatus = "All";

    public bool IsInstallFilterAll          => FilterInstallStatus == "All";
    public bool IsInstallFilterInstalled    => FilterInstallStatus == "Installed";
    public bool IsInstallFilterNotInstalled => FilterInstallStatus == "Uninstalled";

    // ── Cloud library ──────────────────────────────────────────────────────
    public ObservableCollection<Game>   FilteredGames { get; } = new();
    public ObservableCollection<string>         Platforms     { get; } = new();
    /// <summary>Rich platform chips with icon, count, and selected state for the UI.</summary>
    public ObservableCollection<PlatformChipVm> PlatformChips { get; } = new();

    // ── Local drive detection ──────────────────────────────────────────────
    [ObservableProperty] private bool _hasLocalGames;
    [ObservableProperty] private bool _hasRepacks;
    [ObservableProperty] private bool _hasRoms;
    [ObservableProperty] private bool _hasMyGames;
    // Raw (unfiltered) sources — kept so filter can re-apply on the full list
    public ObservableCollection<LocalGame>   LocalGames     { get; } = new();
    public ObservableCollection<LocalRepack> ReadyToInstall { get; } = new();
    public ObservableCollection<LocalRom>    LocalRoms      { get; } = new();
    // Filtered views shown in the UI
    public ObservableCollection<LocalGame>         FilteredLocalGames  { get; } = new();
    public ObservableCollection<LocalRepack>        FilteredRepacks     { get; } = new();
    public ObservableCollection<LocalRom>           FilteredRoms        { get; } = new();
    /// <summary>
    /// Unified filtered list combining LocalGames + Repacks + ROMs for "My Games".
    /// Uses <see cref="BulkObservableCollection{T}"/> so large list replacements fire a single
    /// Reset notification instead of thousands of individual Add events — this prevents the UI
    /// from freezing during background syncs that rebuild the library.
    /// </summary>
    public BulkObservableCollection<LocalGameCardVm> FilteredMyGames { get; } = new();

    // ── Shelves above the grid (Recently Added / Recently Played / Recommended) ──
    private const int ShelfSize = 30;
    /// <summary>Games shown on a shelf; the 6th tile is "All" which opens the full shelf.</summary>
    private const int ShelfPreview = 20;
    private List<LocalGameCardVm> _shelfAdded = new(), _shelfPlayed = new(), _shelfRecommended = new();
    public BulkObservableCollection<LocalGameCardVm> ExpandedShelf { get; } = new();
    [ObservableProperty] private string _expandedShelfTitle = "";
    [ObservableProperty] private bool _isShelfExpanded;
    [ObservableProperty] private bool _hasMoreAdded;
    [ObservableProperty] private bool _hasMorePlayed;
    [ObservableProperty] private bool _hasMoreRecommended;

    [RelayCommand]
    private void ShowShelf(string which)
    {
        var (title, list) = which switch
        {
            "added"  => ("🆕  Recently Added", _shelfAdded),
            "played" => ("▶  Recently Played", _shelfPlayed),
            _        => ("✨  Recommended for you", _shelfRecommended),
        };
        ExpandedShelf.Reset(list);
        ExpandedShelfTitle = title;
        IsShelfExpanded = true;
    }

    [RelayCommand] private void CloseShelf() { IsShelfExpanded = false; ExpandedShelf.Reset(new List<LocalGameCardVm>()); }
    public BulkObservableCollection<LocalGameCardVm> RecentlyAddedShelf  { get; } = new();
    public BulkObservableCollection<LocalGameCardVm> RecentlyPlayedShelf { get; } = new();
    public BulkObservableCollection<LocalGameCardVm> RecommendedShelf    { get; } = new();
    [ObservableProperty] private bool _hasRecentlyAdded;
    [ObservableProperty] private bool _hasRecentlyPlayed;
    [ObservableProperty] private bool _hasRecommended;

    /// <summary>Re-reads the library display settings and rebuilds shelves/badges.</summary>
    public void RefreshShelves() { _rebuildScheduled = false; ScheduleRebuild(); }

    /// <summary>Fills played / added / last-played data on every card in one pass over the session log.</summary>
    private static void AnnotateCards(List<LocalGameCardVm> cards, AppSettings opts)
    {
        var summaries = PlaytimeService.GetSummaries();
        foreach (var c in cards)
        {
            summaries.TryGetValue($"{c.Platform}||{c.Title}", out var s);
            int minutes = Math.Max(s.Minutes, c.SourceCloudGame?.PlaytimeMinutes ?? 0);
            var last = s.LastPlayed;
            if (DateTime.TryParse(c.SourceCloudGame?.LastPlayedAt, null, System.Globalization.DateTimeStyles.RoundtripKind, out var cl)
                && cl.ToUniversalTime() > last) last = cl.ToUniversalTime();
            c.PlayedMinutes  = minutes;
            c.LastPlayedUtc  = last;
            c.AddedUtc       = DateTime.TryParse(c.SourceCloudGame?.AddedAt, null, System.Globalization.DateTimeStyles.RoundtripKind, out var a)
                ? a.ToUniversalTime() : FileTimeUtc(c);
            bool owned = c.SourceCloudGame != null || c.SourceGame != null || c.SourceRom != null || c.IsInstalledLocal;
            c.NotPlayedBadge  = opts.LibraryShowNotPlayedBadge && owned && minutes == 0 && last == DateTime.MinValue;
            c.MultiStoreBadge = opts.LibraryShowMultiStoreBadge && c.Stores.Count > 1;
            c.ShowPlatformGlyph = opts.LibraryShowPlatformIcons;
        }
    }

    private static DateTime FileTimeUtc(LocalGameCardVm c)
    {
        try
        {
            string? path = c.SourceGame?.FolderPath ?? c.SourceRom?.FilePath ?? c.SourceRepack?.FilePath;
            if (string.IsNullOrEmpty(path)) return DateTime.MinValue;
            if (System.IO.Directory.Exists(path)) return System.IO.Directory.GetCreationTimeUtc(path);
            if (System.IO.File.Exists(path)) return System.IO.File.GetCreationTimeUtc(path);
        }
        catch { /* best-effort */ }
        return DateTime.MinValue;
    }

    private static (List<LocalGameCardVm> Added, List<LocalGameCardVm> Played, List<LocalGameCardVm> Recommended)
        ComputeShelves(List<LocalGameCardVm> cards, AppSettings opts)
    {
        var added = opts.LibraryShowRecentlyAdded
            ? cards.Where(c => c.AddedUtc > DateTime.MinValue).OrderByDescending(c => c.AddedUtc).Take(ShelfSize).ToList()
            : new();
        var played = opts.LibraryShowRecentlyPlayed
            ? cards.Where(c => c.LastPlayedUtc > DateTime.MinValue).OrderByDescending(c => c.LastPlayedUtc).Take(ShelfSize).ToList()
            : new();
        var recommended = new List<LocalGameCardVm>();
        if (opts.LibraryShowRecommended)
        {
            // Taste profile from what is played most: favourite genres and platforms.
            var top = cards.Where(c => c.PlayedMinutes > 0).OrderByDescending(c => c.PlayedMinutes).Take(10).ToList();
            var genres = top.Select(c => c.SourceCloudGame?.Genre).Where(g => !string.IsNullOrWhiteSpace(g))
                .GroupBy(g => g!, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.Count(), StringComparer.OrdinalIgnoreCase);
            var platforms = top.GroupBy(c => c.Platform, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(g => g.Key, g => g.Count(), StringComparer.OrdinalIgnoreCase);
            int Score(LocalGameCardVm c)
            {
                int sc = 0;
                if (c.IsInstalledLocal || c.SourceGame != null || c.SourceRom != null) sc += 3;
                if (c.PlayedMinutes == 0) sc += 2;
                if (c.Stores.Count > 1) sc += 1;
                if (platforms.TryGetValue(c.Platform, out var pn)) sc += Math.Min(pn, 3);
                var g = c.SourceCloudGame?.Genre;
                if (!string.IsNullOrWhiteSpace(g) && genres.TryGetValue(g!, out var gn)) sc += 2 * Math.Min(gn, 3);
                if (c.SourceCloudGame?.Rating is double r) sc += r >= 8 ? 1 : 0;
                return sc;
            }
            recommended = cards.Where(c => c.PlayedMinutes < 60 && c.SourceRepack == null)
                .OrderByDescending(Score).ThenByDescending(c => c.AddedUtc).Take(ShelfSize).ToList();
        }
        return (added, played, recommended);
    }

    /// <summary>Invoked when the user clicks a cloud game card.</summary>
    public Action<Game>?        OnOpenDetail       { get; set; }
    /// <summary>Invoked when the user clicks a local/detected game card.</summary>
    public Action<LocalGame>?   OnOpenLocalDetail  { get; set; }
    /// <summary>Invoked when the user clicks a ready-to-install repack card.</summary>
    public Action<LocalRepack>? OnOpenRepackDetail { get; set; }
    /// <summary>Invoked when the user clicks a ROM card.</summary>
    public Action<LocalRom>?    OnOpenRomDetail    { get; set; }
    /// <summary>Invoked when the user clicks any card in the unified My Games section.</summary>
    public Action<LocalGameCardVm>? OnOpenMyGameDetail { get; set; }

    // ── Debounce flag to avoid triple-rebuild when all three scanner events fire ──
    // Only ever read or written inside Dispatcher.UIThread.Post callbacks, so all
    // accesses are sequentially serialised on the UI thread — no locking needed.
    private bool _rebuildScheduled = false;

    /// <summary>True once the library has been built at least once (startup preload), so opening the page is instant.</summary>
    public bool HasBuilt { get; private set; }

    public void Load(List<Game> games)
    {
        _allGames = games;

        // Force a fresh rebuild even if one is already in-flight so the new game list
        // is always picked up by the snapshot in ScheduleRebuild.  This prevents the
        // UI from blocking: all heavy work (BuildMyGamesList, BuildPlatformList,
        // ApplyFilter) runs on a background thread or at Background UI priority via
        // ScheduleRebuild, rather than synchronously on the calling thread.
        _rebuildScheduled = false;
        ScheduleRebuild();
    }

    /// <summary>Called by MainViewModel when the scanner emits new results.</summary>
    public void UpdateLocalGames(IReadOnlyList<LocalGame> games)
    {
        var newGames = games.ToList();
        Avalonia.Threading.Dispatcher.UIThread.Post(() =>
        {
            _allLocalGames = newGames;
            LocalGames.Clear();
            foreach (var g in newGames) LocalGames.Add(g);
            HasLocalGames = LocalGames.Count > 0;
            ScheduleRebuild();
        }, Avalonia.Threading.DispatcherPriority.Background);
    }

    /// <summary>Called by MainViewModel when the scanner emits new repacks.</summary>
    public void UpdateRepacks(IReadOnlyList<LocalRepack> repacks)
    {
        var newRepacks = repacks.ToList();
        Avalonia.Threading.Dispatcher.UIThread.Post(() =>
        {
            _allRepacks = newRepacks;
            ReadyToInstall.Clear();
            foreach (var r in newRepacks) ReadyToInstall.Add(r);
            HasRepacks = ReadyToInstall.Count > 0;
            ScheduleRebuild();
        }, Avalonia.Threading.DispatcherPriority.Background);
    }

    /// <summary>Called by MainViewModel when the scanner emits new ROMs.</summary>
    public void UpdateRoms(IReadOnlyList<LocalRom> roms)
    {
        var newRoms = roms.ToList();
        Avalonia.Threading.Dispatcher.UIThread.Post(() =>
        {
            _allRoms = newRoms;
            LocalRoms.Clear();
            foreach (var r in newRoms) LocalRoms.Add(r);
            HasRoms = LocalRoms.Count > 0;
            ScheduleRebuild();
        }, Avalonia.Threading.DispatcherPriority.Background);
    }

    /// <summary>
    /// Invoked on the UI thread after each scheduled rebuild completes so that
    /// MainViewModel can trigger cover-art enrichment on the freshly built cards.
    /// </summary>
    public Action? OnMyGamesRebuilt { get; set; }

    /// <summary>
    /// Schedules a single deferred rebuild (RebuildMyGames + RebuildPlatforms + ApplyFilter).
    /// Multiple rapid calls collapse into one background pass so the three scanner events
    /// that fire together never trigger more than one expensive rebuild.
    /// The heavy list-building computation runs on a thread-pool thread to avoid
    /// freezing the UI when thousands of games are present.
    /// Fires <see cref="OnMyGamesRebuilt"/> after the rebuild so callers can enrich cover
    /// art once <c>_allMyGames</c> is fully populated.
    /// </summary>
    private void ScheduleRebuild()
    {
        if (_rebuildScheduled) return;
        _rebuildScheduled = true;
        // Take snapshots of the source lists AND current filter settings so the
        // background thread doesn't race with UI-thread updates.
        var localGamesSnap    = _allLocalGames.ToList();
        var repacksSnap       = _allRepacks.ToList();
        var romsSnap          = _allRoms.ToList();
        var allGamesSnap      = _allGames.ToList();
        var filterPlatformSnap = FilterPlatform;
        var searchTextSnap     = SearchText;
        var installStatusSnap  = FilterInstallStatus;
        var storesSnap         = SelectedStores.ToList();
        var platformsSnap      = SelectedPlatforms.ToList();
        string? userSnap       = StoreAccountsService.CurrentUser;

        System.Threading.Tasks.Task.Run(() =>
        {
            // Heavy computation on a background thread — includes filtered list so the
            // UI thread only needs to do a single-Reset collection swap.
            var newMyGames   = BuildMyGamesList(allGamesSnap, localGamesSnap, repacksSnap, romsSnap);
            var newPlatforms = BuildPlatformList(allGamesSnap, localGamesSnap, repacksSnap, romsSnap);
            TagStores(newMyGames, userSnap);
            var libOpts = AppSettingsService.Load();
            AnnotateCards(newMyGames, libOpts);
            var shelves = ComputeShelves(newMyGames, libOpts);

            // Pre-compute filtered My Games on the background thread using the snapshotted
            // filter values.  This avoids doing N individual ObservableCollection.Add calls
            // on the UI thread (which would cause a layout pass per-item and freeze the UI
            // for large libraries during a background cloud sync).
            var filteredMyGames = ComputeFilteredMyGames(
                newMyGames, filterPlatformSnap, searchTextSnap, installStatusSnap, storesSnap, platformsSnap);

            // Switch to UI thread only for collection updates
            Avalonia.Threading.Dispatcher.UIThread.Post(() =>
            {
                _rebuildScheduled = false;
                HasBuilt = true;

                _allMyGames.Clear();
                foreach (var c in newMyGames) _allMyGames.Add(c);

                // Update Platforms list and chips
                var current = FilterPlatform;
                Platforms.Clear();
                Platforms.Add("All");
                foreach (var p in newPlatforms) Platforms.Add(p);
                FilterPlatform = Platforms.Contains(current) ? current : "All";
                RebuildPlatformChips();

                TotalGames = newMyGames.Count;
                _shelfAdded = shelves.Added; _shelfPlayed = shelves.Played; _shelfRecommended = shelves.Recommended;
                RecentlyAddedShelf.Reset(shelves.Added.Take(ShelfPreview).ToList());
                RecentlyPlayedShelf.Reset(shelves.Played.Take(ShelfPreview).ToList());
                RecommendedShelf.Reset(shelves.Recommended.Take(ShelfPreview).ToList());
                HasMoreAdded       = shelves.Added.Count > ShelfPreview;
                HasMorePlayed      = shelves.Played.Count > ShelfPreview;
                HasMoreRecommended = shelves.Recommended.Count > ShelfPreview;
                if (IsShelfExpanded) IsShelfExpanded = false;
                HasRecentlyAdded  = shelves.Added.Count > 0;
                HasRecentlyPlayed = shelves.Played.Count > 0;
                HasRecommended    = shelves.Recommended.Count > 0;

                // If the filter changed between scheduling and arriving here re-apply with
                // current values; otherwise use the pre-computed result (common case).
                if (FilterPlatform == filterPlatformSnap &&
                    SearchText == searchTextSnap &&
                    FilterInstallStatus == installStatusSnap &&
                    SelectedStores.SetEquals(storesSnap) &&
                    SelectedPlatforms.SetEquals(platformsSnap))
                {
                    // Refresh playtime labels before pushing to UI
                    foreach (var card in filteredMyGames)
                    {
                        if (card.SourceCloudGame != null)
                            card.PlaytimeLabel = FormatPlaytime(card.SourceCloudGame.PlaytimeMinutes);
                    }
                    // Batch-replace the collection with a single Reset notification instead of
                    // N individual Add events — keeps the UI thread responsive.
                    FilteredMyGames.Reset(filteredMyGames);
                    HasMyGames = FilteredMyGames.Count > 0;
                    ResetGameFocusAfterRebuild();

                    // Small collections can be updated individually without noticeable lag.
                    ApplyNonMyGamesFilter();
                }
                else
                {
                    // Filter changed mid-flight — fall back to the full ApplyFilter path.
                    ApplyFilter();
                }

                OnMyGamesRebuilt?.Invoke();
            }, Avalonia.Threading.DispatcherPriority.Background);
        });
    }

    /// <summary>Computes the filtered My Games list on any thread.</summary>
    private static List<LocalGameCardVm> ComputeFilteredMyGames(
        List<LocalGameCardVm> allMyGames,
        string filterPlatform,
        string searchText,
        string installStatus,
        IReadOnlyCollection<string>? stores = null,
        IReadOnlyCollection<string>? platforms = null)
    {
        var results = allMyGames.AsEnumerable();

        if (platforms is { Count: > 0 })
            results = results.Where(c => platforms.Contains(c.Platform, StringComparer.OrdinalIgnoreCase));
        else if (filterPlatform != "All")
            results = results.Where(c =>
                string.Equals(c.Platform, filterPlatform, StringComparison.OrdinalIgnoreCase));

        if (stores is { Count: > 0 })
            results = results.Where(c => stores.Any(st => c.Stores.Contains(st)));

        if (!string.IsNullOrWhiteSpace(searchText))
            results = results.Where(c =>
                c.Title.Contains(searchText, StringComparison.OrdinalIgnoreCase));

        if (installStatus is "Installed" or "Uninstalled")
        {
            bool wantInstalled = installStatus == "Installed";
            results = results.Where(c =>
            {
                if (c.SourceCloudGame != null &&
                    !string.Equals(c.Platform, "PC", StringComparison.OrdinalIgnoreCase))
                    return true;
                return wantInstalled ? c.IsInstalledLocal : !c.IsInstalledLocal;
            });
        }

        return results.OrderBy(c => c.Title, StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>
    /// Updates only the smaller filtered collections (LocalGames, Repacks, ROMs)
    /// without touching FilteredMyGames, which is handled by the bulk-reset path.
    /// </summary>
    private void ApplyNonMyGamesFilter()
    {
        var search = SearchText;
        var plat   = FilterPlatform;

        FilteredGames.Clear();

        FilteredLocalGames.Clear();
        if (plat == "All" || string.Equals(plat, "PC", StringComparison.OrdinalIgnoreCase))
        {
            var localResults = _allLocalGames.AsEnumerable();
            if (!string.IsNullOrWhiteSpace(search))
                localResults = localResults.Where(g =>
                    g.Title.Contains(search, StringComparison.OrdinalIgnoreCase));
            foreach (var g in localResults.OrderBy(g => g.Title))
                FilteredLocalGames.Add(g);
        }
        HasLocalGames = FilteredLocalGames.Count > 0;

        FilteredRepacks.Clear();
        if (plat == "All" || string.Equals(plat, "PC", StringComparison.OrdinalIgnoreCase))
        {
            var repackResults = _allRepacks.AsEnumerable();
            if (!string.IsNullOrWhiteSpace(search))
                repackResults = repackResults.Where(r =>
                    r.Title.Contains(search, StringComparison.OrdinalIgnoreCase));
            foreach (var r in repackResults.OrderBy(r => r.Title))
                FilteredRepacks.Add(r);
        }
        HasRepacks = FilteredRepacks.Count > 0;

        FilteredRoms.Clear();
        var romResults = _allRoms.AsEnumerable();
        if (plat != "All")
            romResults = romResults.Where(r =>
                string.Equals(r.Platform, plat, StringComparison.OrdinalIgnoreCase));
        if (!string.IsNullOrWhiteSpace(search))
            romResults = romResults.Where(r =>
                r.Title.Contains(search, StringComparison.OrdinalIgnoreCase));
        foreach (var r in romResults.OrderBy(r => r.Title))
            FilteredRoms.Add(r);
        HasRoms = FilteredRoms.Count > 0;
    }

    /// <summary>
    /// Called by MainViewModel after background cover-art enrichment updates a card's
    /// CoverUrl and CoverGradient from the Games.Database.
    /// </summary>
    /// <summary>
    /// Returns a dictionary keyed by <c>"platform||title"</c> (lower-case) for O(1)
    /// achievement-label updates.  Unlike <see cref="FindMyGameCard"/> (O(n) per call),
    /// this is built once and shared across the entire <c>RefreshMyGamesAchievementLabelsAsync</c>
    /// pass, avoiding the O(n²) linear-scan pattern.
    /// </summary>
    public Dictionary<string, LocalGameCardVm> GetMyGameCardsDictionary()
    {
        var dict = new Dictionary<string, LocalGameCardVm>(
            _allMyGames.Count, StringComparer.OrdinalIgnoreCase);
        foreach (var card in _allMyGames)
        {
            string key = $"{card.Platform.ToLowerInvariant()}||{card.Title.ToLowerInvariant()}";
            dict.TryAdd(key, card);
        }
        return dict;
    }

    public LocalGameCardVm? FindMyGameCard(string title, string platform)
    {
        return _allMyGames.FirstOrDefault(c =>
            string.Equals(c.Title, title, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(c.Platform, platform, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// Returns a snapshot of all platform/title/titleId tuples in the My Games list so
    /// MainViewModel can enrich cover art without accessing private fields.
    /// </summary>
    public IReadOnlyList<(string Title, string Platform, string? TitleId)> GetMyGameSources()
    {
        return _allMyGames
            .Select(c => (c.Title, c.Platform, c.SourceRom?.TitleId ?? c.SourceCloudGame?.TitleId))
            .Distinct()
            .ToList();
    }

    /// <summary>Store filter (multi-select tick boxes); empty = every store.</summary>
    public HashSet<string> SelectedStores { get; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>Platform filter from the right-stick menu (multi-select); empty = use <see cref="FilterPlatform"/>.</summary>
    public HashSet<string> SelectedPlatforms { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Tags each card with the stores that own/provide it so the Store filter can match.</summary>
    private static void TagStores(List<LocalGameCardVm> cards, string? user)
    {
        var owned = new Dictionary<string, HashSet<string>>();
        foreach (var og in OwnedStoreGamesService.All(user))
        {
            string key = OwnedStoreGamesService.Normalize(og.Title);
            if (!owned.TryGetValue(key, out var set)) owned[key] = set = new(StringComparer.OrdinalIgnoreCase);
            set.Add(og.Store);
        }
        foreach (var c in cards)
        {
            var st = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (owned.TryGetValue(OwnedStoreGamesService.Normalize(c.Title), out var o)) st.UnionWith(o);
            if ((c.SourceCloudGame?.SteamAppId ?? 0) > 0 || (c.SourceGame?.SteamAppId ?? 0) > 0 || c.SourceGame?.Source == "Steam") st.Add("Steam");
            if (c.SourceGame?.Source is "Epic" or "Epic Games") st.Add("Epic Games");
            else if (c.SourceGame?.Source is "GOG" or "Xbox" or "EA" or "Ubisoft" or "Battle.net" or "itch.io") st.Add(c.SourceGame.Source);
            if (c.SourceRepack != null) st.Add("Repack");
            c.Stores = st;
        }
    }

    partial void OnFilterPlatformChanged(string value)
    {
        if (SelectedPlatforms.Count > 0 && value != "All") SelectedPlatforms.Clear();
        // Update chip selection state
        foreach (var chip in PlatformChips)
            chip.IsSelected = string.Equals(chip.Name, value, StringComparison.OrdinalIgnoreCase);
        ApplyFilter();
    }
    partial void OnSearchTextChanged(string value)          => _ = ApplySearchDebouncedAsync();
    partial void OnFilterInstallStatusChanged(string value) => ApplyFilter();

    [RelayCommand]
    private void SetInstallFilter(string status) => FilterInstallStatus = status;

    [RelayCommand]
    private void SetPlatform(string platform) => FilterPlatform = platform;

    // ── Controller navigation helpers ─────────────────────────────────────────

    /// <summary>
    /// Invoked by MainWindow when the user presses Y on the controller while in the
    /// library — should focus the search TextBox so the user can type immediately.
    /// Wired in LibraryView.axaml.cs.
    /// </summary>
    public Action? FocusSearchRequested { get; set; }

    // ── Controller / keyboard game-list focus ──────────────────────────────
    /// <summary>
    /// Index of the currently focused game card in <see cref="FilteredMyGames"/>.
    /// −1 means no card is focused.
    /// </summary>
    [ObservableProperty] private int _focusedGameIndex = -1;

    /// <summary>The card currently focused by controller/keyboard navigation, or null.</summary>
    [ObservableProperty] private LocalGameCardVm? _focusedGame;

    /// <summary>True when a game card in the list has controller/keyboard focus.</summary>
    [ObservableProperty] private bool _hasFocusedGame;

    /// <summary>
    /// Invoked when the user presses Enter/A while a game card is focused —
    /// opens the game-detail overlay for that card.
    /// Wired by MainViewModel.
    /// </summary>
    public Action<LocalGameCardVm>? OpenFocusedGameRequested { get; set; }
    public Action<LocalGameCardVm>? PlayFocusedGameRequested { get; set; }
    public Action<LocalGameCardVm>? MenuFocusedGameRequested { get; set; }

    /// <summary>
    /// Moves the focused game card up (<paramref name="delta"/> = −1) or
    /// down (<paramref name="delta"/> = +1) in <see cref="FilteredMyGames"/>.
    /// Auto-selects index 0 when nothing is focused yet (delta ignored).
    /// </summary>
    public void MoveGameFocus(int delta)
    {
        if (FilteredMyGames.Count == 0)
        {
            FocusedGameIndex = -1;
            FocusedGame = null;
            HasFocusedGame = false;
            return;
        }

        int next;
        if (FocusedGameIndex < 0)
            next = 0; // first activation
        else
            next = Math.Clamp(FocusedGameIndex + delta, 0, FilteredMyGames.Count - 1);

        SetFocusedGameAt(next);
    }

    /// <summary>Supplies the number of cards per row (set by the view from the live layout).</summary>
    public Func<int>? ColumnsProvider { get; set; }

    /// <summary>Moves focus one row up (−1) or down (+1), keeping the same column.</summary>
    /// <summary>True when there is no game row below the focused one (Down should reach the nav menu).</summary>
    public bool IsOnLastRow
    {
        get
        {
            if (FilteredMyGames.Count == 0 || FocusedGameIndex < 0) return true;
            int cols = Math.Max(1, ColumnsProvider?.Invoke() ?? 1);
            return FocusedGameIndex + cols >= FilteredMyGames.Count;
        }
    }

    public void MoveGameFocusRow(int direction)
    {
        if (FilteredMyGames.Count == 0 || FocusedGameIndex < 0)
        {
            MoveGameFocus(0);
            return;
        }
        int cols = Math.Max(1, ColumnsProvider?.Invoke() ?? 1);
        int next = FocusedGameIndex + direction * cols;
        if (next < 0 || next >= FilteredMyGames.Count) return;
        SetFocusedGameAt(next);
    }

    // ── Shelf focus (shelves are rows above the grid, like the store) ─────────
    [ObservableProperty] private LocalGameCardVm? _focusedShelfCard;
    private int _shelfRow = -1, _shelfCol;

    private List<IReadOnlyList<LocalGameCardVm>> ShelfRows()
    {
        var rows = new List<IReadOnlyList<LocalGameCardVm>>();
        if (IsShelfExpanded) return rows;
        if (HasRecentlyAdded && RecentlyAddedShelf.Count > 0) rows.Add(RecentlyAddedShelf);
        if (HasRecentlyPlayed && RecentlyPlayedShelf.Count > 0) rows.Add(RecentlyPlayedShelf);
        if (HasRecommended && RecommendedShelf.Count > 0) rows.Add(RecommendedShelf);
        return rows;
    }

    private void ClearShelfFocus()
    {
        if (FocusedShelfCard != null) FocusedShelfCard.IsFocused = false;
        FocusedShelfCard = null;
        _shelfRow = -1;
    }

    private void FocusShelfCell(List<IReadOnlyList<LocalGameCardVm>> rows, int row, int col)
    {
        if (FocusedShelfCard != null) FocusedShelfCard.IsFocused = false;
        _shelfRow = row;
        _shelfCol = Math.Clamp(col, 0, rows[row].Count - 1);
        FocusedShelfCard = rows[row][_shelfCol];
        FocusedShelfCard.IsFocused = true;
    }

    /// <summary>
    /// Controller/keyboard navigation through the shelves above the grid: Left/Right along a shelf,
    /// Up/Down between shelves and into the grid. Returns true when the key was consumed.
    /// </summary>
    public bool HandleShelfKey(Avalonia.Input.Key key)
    {
        var rows = ShelfRows();
        if (rows.Count == 0) { if (_shelfRow >= 0) ClearShelfFocus(); return false; }

        if (_shelfRow < 0)
        {
            int cols = Math.Max(1, ColumnsProvider?.Invoke() ?? 1);
            if (key != Avalonia.Input.Key.Up || FocusedGameIndex < 0 || FocusedGameIndex >= cols) return false;
            int col = FocusedGameIndex;
            SetFocusedGameAt(-1);
            FocusShelfCell(rows, rows.Count - 1, col);
            return true;
        }

        if (_shelfRow >= rows.Count) { ClearShelfFocus(); return false; }
        switch (key)
        {
            case Avalonia.Input.Key.Left:  FocusShelfCell(rows, _shelfRow, _shelfCol - 1); return true;
            case Avalonia.Input.Key.Right: FocusShelfCell(rows, _shelfRow, _shelfCol + 1); return true;
            case Avalonia.Input.Key.Up:
                if (_shelfRow > 0) FocusShelfCell(rows, _shelfRow - 1, _shelfCol);
                return true;
            case Avalonia.Input.Key.Down:
                if (_shelfRow < rows.Count - 1) FocusShelfCell(rows, _shelfRow + 1, _shelfCol);
                else
                {
                    int col = _shelfCol;
                    ClearShelfFocus();
                    if (FilteredMyGames.Count > 0) SetFocusedGameAt(Math.Min(col, FilteredMyGames.Count - 1));
                }
                return true;
            case Avalonia.Input.Key.Enter:
                if (FocusedShelfCard != null) OpenFocusedGameRequested?.Invoke(FocusedShelfCard);
                return true;
        }
        return false;
    }

    /// <summary>Opens the detail overlay for the currently focused game card.</summary>
    public void ActivateFocusedGame()
    {
        if (FocusedGame != null)
            OpenFocusedGameRequested?.Invoke(FocusedGame);
    }

    private LocalGameCardVm? CurrentFocusedCard => FocusedShelfCard ?? FocusedGame;

    /// <summary>X: play the highlighted game.</summary>
    public void PlayFocusedGame() { if (CurrentFocusedCard is { } c) PlayFocusedGameRequested?.Invoke(c); }

    /// <summary>Start: open the highlighted game's options menu.</summary>
    public void MenuFocusedGame() { if (CurrentFocusedCard is { } c) MenuFocusedGameRequested?.Invoke(c); }

    private void SetFocusedGameAt(int index)
    {
        if (index >= 0) ClearShelfFocus();
        // Clear old IsFocused flag
        if (FocusedGameIndex >= 0 && FocusedGameIndex < FilteredMyGames.Count)
            FilteredMyGames[FocusedGameIndex].IsFocused = false;

        if (index < 0 || index >= FilteredMyGames.Count)
        {
            FocusedGameIndex = -1;
            FocusedGame = null;
            HasFocusedGame = false;
            return;
        }

        FocusedGameIndex = index;
        FocusedGame = FilteredMyGames[index];
        FocusedGame.IsFocused = true;
        HasFocusedGame = true;
    }

    /// <summary>
    /// Resets game focus to the first card after a list rebuild.
    /// Called internally whenever FilteredMyGames is replaced.
    /// </summary>
    private void ResetGameFocusAfterRebuild()
    {
        if (FilteredMyGames.Count > 0)
            SetFocusedGameAt(0);
        else
        {
            FocusedGameIndex = -1;
            FocusedGame = null;
            HasFocusedGame = false;
        }
    }

    // ── Filter box (X) and platform box (right-stick click) ───────────────
    [ObservableProperty] private bool _isFilterMenuOpen;
    [ObservableProperty] private int  _filterMenuIndex;
    [ObservableProperty] private string _filterMenuTitle = "Filters";
    private bool _platformMenuMode;

    private List<(string Kind, string Value, string Label)> FilterMenuEntries()
    {
        var list = new List<(string, string, string)>();
        list.Add(("Header", "", "Show"));
        list.Add(("Install", "All", "All games"));
        list.Add(("Install", "Installed", "Installed"));
        list.Add(("Install", "Uninstalled", "Not installed"));
        var stores = new List<string> { "Steam", "Epic Games" };
        foreach (var st in _allMyGames.SelectMany(c => c.Stores).Concat(OwnedStoreGamesService.All(StoreAccountsService.CurrentUser).Select(o => o.Store)))
            if (!stores.Contains(st, StringComparer.OrdinalIgnoreCase)) stores.Add(st);
        list.Add(("Header", "", "Stores"));
        foreach (var st in stores) list.Add(("Store", st, st));
        var plats = Platforms.Where(p => p != "All").ToList();
        if (plats.Count > 0) list.Add(("Header", "", "Platforms"));
        foreach (var plat in plats) list.Add(("PlatformMulti", plat, plat));
        return list;
    }

    public ObservableCollection<FilterMenuItem> FilterMenuItems { get; } = new();

    public sealed partial class FilterMenuItem : ObservableObject
    {
        public string Kind  { get; init; } = "";
        public string Value { get; init; } = "";
        public string Label { get; init; } = "";
        public bool IsHeader => Kind == "Header";
        public bool IsMulti => Kind is "Store" or "PlatformMulti";
        [ObservableProperty] [NotifyPropertyChangedFor(nameof(Mark))] private bool _isHighlighted;
        [ObservableProperty] [NotifyPropertyChangedFor(nameof(Mark))] private bool _isActive;
        /// <summary>Tick-box glyph for multi-select rows; single-select rows only show a tick when active.</summary>
        public string Mark => IsMulti ? (IsActive ? "☑" : "☐") : (IsActive ? "✓" : "");
    }

    public void OpenFilterMenu() => OpenMenu(false);
    public void OpenPlatformMenu() => OpenMenu(false);

    private void OpenMenu(bool platforms)
    {
        _platformMenuMode = platforms;
        FilterMenuTitle = "Filters";
        FilterMenuItems.Clear();
        foreach (var (k, v, l) in FilterMenuEntries())
            FilterMenuItems.Add(new FilterMenuItem { Kind = k, Value = v, Label = l });
        FilterMenuIndex = FilterMenuItems.ToList().FindIndex(i => !i.IsHeader);
        RefreshFilterMenu();
        IsFilterMenuOpen = true;
    }

    /// <summary>True while the platform box (not the filter box) is showing.</summary>
    public bool IsPlatformMenuMode => _platformMenuMode;

    [RelayCommand] public void CloseFilterMenu() => IsFilterMenuOpen = false;

    public void MoveFilterMenu(int delta)
    {
        if (FilterMenuItems.Count == 0) return;
        int i = FilterMenuIndex;
        do { i += delta; } while (i >= 0 && i < FilterMenuItems.Count && FilterMenuItems[i].IsHeader);
        if (i >= 0 && i < FilterMenuItems.Count) FilterMenuIndex = i;
        RefreshFilterMenu();
    }

    public void ApplyFilterMenuSelection()
    {
        if (FilterMenuIndex < 0 || FilterMenuIndex >= FilterMenuItems.Count) return;
        var item = FilterMenuItems[FilterMenuIndex];
        switch (item.Kind)
        {
            case "Install": FilterInstallStatus = item.Value; break;
            case "Store":
                if (!SelectedStores.Remove(item.Value)) SelectedStores.Add(item.Value);
                ApplyFilter();
                break;
            case "PlatformMulti":
                if (!SelectedPlatforms.Remove(item.Value)) SelectedPlatforms.Add(item.Value);
                if (FilterPlatform != "All") FilterPlatform = "All";
                else { foreach (var chip in PlatformChips) chip.IsSelected = chip.Name == "All" && SelectedPlatforms.Count == 0; ApplyFilter(); }
                break;
        }
        RefreshFilterMenu();
    }

    private void RefreshFilterMenu()
    {
        for (int i = 0; i < FilterMenuItems.Count; i++)
        {
            var it = FilterMenuItems[i];
            it.IsHighlighted = i == FilterMenuIndex;
            it.IsActive = it.Kind switch
            {
                "Install" => it.Value == FilterInstallStatus,
                "Store" => SelectedStores.Contains(it.Value),
                "PlatformMulti" => SelectedPlatforms.Contains(it.Value),
                _ => it.Value == FilterPlatform,
            };
        }
    }

    // ── On-screen keyboard (Y) ────────────────────────────────────────────
    public static readonly string[][] KeyboardRows =
    {
        new[] { "1","2","3","4","5","6","7","8","9","0" },
        new[] { "Q","W","E","R","T","Y","U","I","O","P" },
        new[] { "A","S","D","F","G","H","J","K","L","'" },
        new[] { "Z","X","C","V","B","N","M",":","-","." },
        new[] { "Space","Backspace","Clear","Done" },
    };

    [ObservableProperty] private bool _isKeyboardOpen;
    [ObservableProperty] private int  _keyboardRow;
    [ObservableProperty] private int  _keyboardCol;

    public ObservableCollection<KeyboardRowVm> KeyboardRowItems { get; } = new();

    public sealed partial class KeyboardKeyVm : ObservableObject
    {
        public string Label { get; init; } = "";
        public bool IsWide => Label.Length > 1;
        [ObservableProperty] private bool _isHighlighted;
    }

    public sealed class KeyboardRowVm
    {
        public List<KeyboardKeyVm> Keys { get; init; } = new();
    }

    public void OpenKeyboard()
    {
        if (KeyboardRowItems.Count == 0)
            foreach (var row in KeyboardRows)
                KeyboardRowItems.Add(new KeyboardRowVm { Keys = row.Select(k => new KeyboardKeyVm { Label = k }).ToList() });
        KeyboardRow = 1; KeyboardCol = 0;
        RefreshKeyboard();
        IsKeyboardOpen = true;
    }

    [RelayCommand] public void CloseKeyboard() => IsKeyboardOpen = false;

    public void MoveKeyboard(int dRow, int dCol)
    {
        if (KeyboardRowItems.Count == 0) return;
        int r = Math.Clamp(KeyboardRow + dRow, 0, KeyboardRowItems.Count - 1);
        int rowLen = KeyboardRowItems[r].Keys.Count;
        int c = dRow != 0 ? Math.Min(KeyboardCol, rowLen - 1)
                          : Math.Clamp(KeyboardCol + dCol, 0, rowLen - 1);
        KeyboardRow = r; KeyboardCol = c;
        RefreshKeyboard();
    }

    public void PressKeyboardKey()
    {
        if (KeyboardRow >= KeyboardRowItems.Count) return;
        var key = KeyboardRowItems[KeyboardRow].Keys[KeyboardCol].Label;
        switch (key)
        {
            case "Space":     SearchText += " "; break;
            case "Backspace": BackspaceSearch(); break;
            case "Clear":     SearchText = ""; break;
            case "Done":      IsKeyboardOpen = false; break;
            default:          SearchText += key.ToLowerInvariant(); break;
        }
    }

    public void BackspaceSearch()
    {
        if (SearchText.Length > 0) SearchText = SearchText[..^1];
    }

    private void RefreshKeyboard()
    {
        for (int r = 0; r < KeyboardRowItems.Count; r++)
            for (int c = 0; c < KeyboardRowItems[r].Keys.Count; c++)
                KeyboardRowItems[r].Keys[c].IsHighlighted = r == KeyboardRow && c == KeyboardCol;
    }

    /// <summary>True while the filter box or on-screen keyboard is covering the library.</summary>
    public bool IsOverlayOpen => IsFilterMenuOpen || IsKeyboardOpen;

    partial void OnIsFilterMenuOpenChanged(bool value) => OnPropertyChanged(nameof(IsOverlayOpen));
    partial void OnIsKeyboardOpenChanged(bool value)   => OnPropertyChanged(nameof(IsOverlayOpen));

    private static readonly string[] _installFilters = { "All", "Installed", "Uninstalled" };

    /// <summary>
    /// Cycles the install-status filter chip by <paramref name="delta"/> steps.
    /// Called by the LB (−1) / RB (+1) controller handler in MainWindow.
    /// </summary>
    public void CycleInstallFilter(int delta)
    {
        int idx  = Array.IndexOf(_installFilters, FilterInstallStatus);
        if (idx < 0) idx = 0;
        idx = (idx + delta + _installFilters.Length) % _installFilters.Length;
        FilterInstallStatus = _installFilters[idx];
    }

    /// <summary>
    /// Cycles the platform filter to the next (delta = +1) or previous (delta = −1)
    /// platform in the <see cref="Platforms"/> list.
    /// Called by the X controller handler in MainWindow.
    /// </summary>
    public void CyclePlatform(int delta)
    {
        if (Platforms.Count == 0) return;
        var list = Platforms.ToList();
        int idx  = list.IndexOf(FilterPlatform);
        if (idx < 0) idx = 0;
        idx = (idx + delta + list.Count) % list.Count;
        FilterPlatform = list[idx];
    }

    [RelayCommand]
    private void OpenGameDetail(Game? game)
    {
        if (game != null) OnOpenDetail?.Invoke(game);
    }

    [RelayCommand]
    private void OpenLocalGameDetail(LocalGame? game)
    {
        if (game != null) OnOpenLocalDetail?.Invoke(game);
    }

    [RelayCommand]
    private void OpenRepackDetail(LocalRepack? repack)
    {
        if (repack != null) OnOpenRepackDetail?.Invoke(repack);
    }

    [RelayCommand]
    private void OpenRomDetail(LocalRom? rom)
    {
        if (rom != null) OnOpenRomDetail?.Invoke(rom);
    }

    [RelayCommand]
    private void OpenMyGameDetail(LocalGameCardVm? card)
    {
        if (card != null) OnOpenMyGameDetail?.Invoke(card);
    }

    // ── Private helpers ────────────────────────────────────────────────────

    /// <summary>True when a local ROM matches the cloud game by platform + TitleID or fuzzy title.</summary>
    private static bool IsRomInstalled(List<LocalRom> roms, string normalizedPlatform, GameLauncher.Models.Game g)
    {
        string stripped = PlatformHelper.NormalizeTitleForComparison(g.Title);
        foreach (var r in roms)
        {
            if (!string.Equals(PlatformHelper.NormalizePlatform(r.Platform), normalizedPlatform, StringComparison.OrdinalIgnoreCase))
                continue;
            if (!string.IsNullOrEmpty(r.TitleId) && string.Equals(r.TitleId, g.TitleId, StringComparison.OrdinalIgnoreCase))
                return true;
            if (string.Equals(PlatformHelper.NormalizeTitleForComparison(r.Title), stripped, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    /// <summary>Rebuilds _allMyGames from the current three source lists.</summary>
    private void RebuildMyGames()
    {
        _allMyGames.Clear();

        // Build a normalized installed-title set for fuzzy repack deduplication.
        var installedTitles = GameScannerService.BuildFuzzyTitleSet(
            _allLocalGames.Select(g => g.Title));

        var cloudByPlatform = _allGames
            .GroupBy(g => GameLauncher.Models.PlatformHelper.NormalizePlatform(g.Platform),
                     StringComparer.OrdinalIgnoreCase)
            .ToDictionary(
                grp => grp.Key,
                grp => new HashSet<string>(grp.Select(g => g.Title), StringComparer.OrdinalIgnoreCase),
                StringComparer.OrdinalIgnoreCase);

        var cloudSteamAppIds = new HashSet<long>(
            _allGames
                .Where(g => g.SteamAppId.HasValue && g.SteamAppId.Value > 0)
                .Select(g => g.SteamAppId!.Value));

        cloudByPlatform.TryGetValue("PC", out var cloudPcTitles);
        var cloudPcStripped = cloudPcTitles != null
            ? new HashSet<string>(
                cloudPcTitles.Select(PlatformHelper.StripSpecialSymbols),
                StringComparer.OrdinalIgnoreCase)
            : null;

        // Build install-status lookup sets for local PC games
        var localSteamAppIds = new HashSet<long>(
            _allLocalGames.Where(g => g.SteamAppId > 0).Select(g => (long)g.SteamAppId));
        var localTitlesStripped = new HashSet<string>(
            _allLocalGames.Select(g => PlatformHelper.StripSpecialSymbols(g.Title)),
            StringComparer.OrdinalIgnoreCase);

        // Cloud library games
        var seenCloud = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var g in _allGames)
        {
            string normalizedPlatform = GameLauncher.Models.PlatformHelper.NormalizePlatform(g.Platform);
            if (!seenCloud.Add(normalizedPlatform + "|" + PlatformHelper.StripSpecialSymbols(g.Title))) continue;
            bool isInstalled = false;
            if (string.Equals(normalizedPlatform, "PC", StringComparison.OrdinalIgnoreCase))
            {
                isInstalled = (g.SteamAppId > 0 && localSteamAppIds.Contains(g.SteamAppId.Value))
                           || localTitlesStripped.Contains(PlatformHelper.StripSpecialSymbols(g.Title));
            }
            else
            {
                isInstalled = IsRomInstalled(_allRoms, normalizedPlatform, g);
            }
            _allMyGames.Add(new LocalGameCardVm
            {
                Title            = g.Title,
                Platform         = normalizedPlatform,
                CoverUrl         = g.CoverUrl,
                CoverGradient    = g.CoverGradient ?? "#0d1117,#1f2937",
                SourceCloudGame  = g,
                IsInstalledLocal = isInstalled,
                PlaytimeLabel    = FormatPlaytime(g.PlaytimeMinutes),
            });
        }

        // Local PC games NOT already represented in the cloud library
        foreach (var g in _allLocalGames)
        {
            if (cloudPcTitles != null &&
                (cloudPcTitles.Contains(g.Title) ||
                 cloudPcStripped!.Contains(PlatformHelper.StripSpecialSymbols(g.Title))))
                continue;
            if (g.SteamAppId > 0 && cloudSteamAppIds.Contains(g.SteamAppId))
                continue;

            _allMyGames.Add(new LocalGameCardVm
            {
                Title         = g.Title,
                Platform      = "PC",
                CoverGradient = "#0d2137,#163d5e",
                SourceGame    = g,
                PlaytimeLabel = FormatPlaytime(Services.PlaytimeService.GetTotalMinutes("PC", g.Title)),
            });
        }

        // Repacks → platform = "PC"
        // Skip repacks whose game is already installed (detected in the Games folder).
        // Use the shared fuzzy helper so name variants (symbols, "–" vs ":", spacing)
        // don't create duplicate cards for the same title.
        // Also skip repacks already represented in the cloud library — clicking the
        // cloud card handles the repack install path via OpenDetailFromGame.
        foreach (var r in _allRepacks)
        {
            if (GameScannerService.RepackMatchesInstalledTitle(r.Title, installedTitles))
                continue;

            if (cloudPcTitles != null &&
                (cloudPcTitles.Contains(r.Title) ||
                 cloudPcStripped!.Contains(PlatformHelper.StripSpecialSymbols(r.Title))))
                continue;

            _allMyGames.Add(new LocalGameCardVm
            {
                Title          = r.Title,
                Platform       = "PC",
                CoverGradient  = r.IsInstalledGame ? "#0d2137,#163d5e" : "#2d1b00,#5c3800",
                SourceRepack   = r,
            });
        }

        // Build a lookup of cloud library games by (normalizedPlatform, titleId) for
        // deduplication of folder-based ROMs (PS3/PS4/Switch) that use TitleID as folder name.
        var cloudByPlatformTitleId = _allGames
            .Where(g => !string.IsNullOrEmpty(g.TitleId))
            .GroupBy(g => GameLauncher.Models.PlatformHelper.NormalizePlatform(g.Platform),
                     StringComparer.OrdinalIgnoreCase)
            .ToDictionary(
                grp => grp.Key,
                grp => new HashSet<string>(grp.Select(g => g.TitleId!), StringComparer.OrdinalIgnoreCase),
                StringComparer.OrdinalIgnoreCase);

        // ROMs → platform from the ROM itself
        // Skip ROMs whose title + platform already exist in the cloud library to avoid
        // showing the same game twice (once from the library JSON, once from the local scan).
        // Use fuzzy comparison (strip ™/®/© symbols) to handle official titles like
        // "Mario Kart™ 8 Deluxe" (cloud) vs "Mario Kart 8 Deluxe" (local folder).
        // Also deduplicate by TitleID for PS3/PS4/Switch folder-based ROMs where
        // the ROM folder name is the TitleID (e.g. "CUSA00572") not the game title.
        foreach (var r in _allRoms)
        {
            // Deduplicate by TitleID when the ROM has one (folder-based PS3/PS4/Switch)
            if (!string.IsNullOrEmpty(r.TitleId) &&
                cloudByPlatformTitleId.TryGetValue(PlatformHelper.NormalizePlatform(r.Platform), out var cloudTitleIds) &&
                cloudTitleIds.Contains(r.TitleId))
                continue;

            if (cloudByPlatform.TryGetValue(PlatformHelper.NormalizePlatform(r.Platform), out var cloudTitles) &&
                (cloudTitles.Contains(r.Title) ||
                 cloudTitles.Any(ct => string.Equals(
                     PlatformHelper.NormalizeTitleForComparison(ct),
                     PlatformHelper.NormalizeTitleForComparison(r.Title),
                     StringComparison.OrdinalIgnoreCase))))
                continue;

            _allMyGames.Add(new LocalGameCardVm
            {
                Title          = r.Title,
                Platform       = r.Platform,
                CoverGradient  = "#0d1f3c,#1a3264",
                SourceRom      = r,
            });
        }
    }

    /// <summary>
    /// Pure (no side-effects) version of <see cref="RebuildMyGames"/> that works on
    /// snapshot lists passed in as parameters.  Safe to call from a background thread.
    /// </summary>
    private static List<LocalGameCardVm> BuildMyGamesList(
        List<GameLauncher.Models.Game> allGames,
        List<LocalGame> localGames,
        List<LocalRepack> repacks,
        List<LocalRom> roms)
    {
        var result = new List<LocalGameCardVm>();

        var installedTitles = GameScannerService.BuildFuzzyTitleSet(
            localGames.Select(g => g.Title));

        var cloudByPlatform = allGames
            .GroupBy(g => PlatformHelper.NormalizePlatform(g.Platform), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(
                grp => grp.Key,
                grp => new HashSet<string>(grp.Select(g => g.Title), StringComparer.OrdinalIgnoreCase),
                StringComparer.OrdinalIgnoreCase);

        cloudByPlatform.TryGetValue("PC", out var cloudPcTitles);
        var cloudPcStripped = cloudPcTitles != null
            ? new HashSet<string>(cloudPcTitles.Select(PlatformHelper.StripSpecialSymbols), StringComparer.OrdinalIgnoreCase)
            : null;

        var cloudSteamAppIds = new HashSet<long>(
            allGames
                .Where(g => g.SteamAppId.HasValue && g.SteamAppId.Value > 0)
                .Select(g => g.SteamAppId!.Value));

        // ── Build install-status lookup sets for local PC games ───────────────
        // These let us mark cloud PC entries as Installed/Not Installed.
        var localSteamAppIds = new HashSet<long>(
            localGames.Where(g => g.SteamAppId > 0).Select(g => (long)g.SteamAppId));
        var localTitlesStripped = new HashSet<string>(
            localGames.Select(g => PlatformHelper.StripSpecialSymbols(g.Title)),
            StringComparer.OrdinalIgnoreCase);

        // ── ALL cloud library games (first, so they sort to the top before dedup below) ──
        var seenCloud = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var g in allGames)
        {
            string normalizedPlatform = PlatformHelper.NormalizePlatform(g.Platform);
            if (!seenCloud.Add(normalizedPlatform + "|" + PlatformHelper.StripSpecialSymbols(g.Title))) continue;
            bool isInstalled = false;
            if (string.Equals(normalizedPlatform, "PC", StringComparison.OrdinalIgnoreCase))
            {
                // A cloud PC game counts as locally installed when a matching local game is
                // found by SteamAppId (most reliable) or by stripped title as a fallback.
                isInstalled = (g.SteamAppId > 0 && localSteamAppIds.Contains(g.SteamAppId.Value))
                           || localTitlesStripped.Contains(PlatformHelper.StripSpecialSymbols(g.Title));
            }
            else
            {
                isInstalled = IsRomInstalled(roms, normalizedPlatform, g);
            }

            result.Add(new LocalGameCardVm
            {
                Title            = g.Title,
                Platform         = normalizedPlatform,
                CoverUrl         = g.CoverUrl,
                CoverGradient    = g.CoverGradient ?? "#0d1117,#1f2937",
                SourceCloudGame  = g,
                IsInstalledLocal = isInstalled,
                PlaytimeLabel    = FormatPlaytime(g.PlaytimeMinutes),
            });
        }

        // ── Local PC games NOT already represented in the cloud library ───────
        foreach (var g in localGames)
        {
            if (cloudPcTitles != null &&
                (cloudPcTitles.Contains(g.Title) ||
                 cloudPcStripped!.Contains(PlatformHelper.StripSpecialSymbols(g.Title))))
                continue;

            if (g.SteamAppId > 0 && cloudSteamAppIds.Contains(g.SteamAppId))
                continue;

            result.Add(new LocalGameCardVm
            {
                Title         = g.Title,
                Platform      = "PC",
                CoverGradient = "#0d2137,#163d5e",
                SourceGame    = g,
                PlaytimeLabel = FormatPlaytime(Services.PlaytimeService.GetTotalMinutes("PC", g.Title)),
            });
        }

        foreach (var r in repacks)
        {
            if (GameScannerService.RepackMatchesInstalledTitle(r.Title, installedTitles))
                continue;

            // Also skip if the cloud library already has a matching PC entry — clicking the
            // cloud card already handles the repack install path via OpenDetailFromGame.
            if (cloudPcTitles != null &&
                (cloudPcTitles.Contains(r.Title) ||
                 cloudPcStripped!.Contains(PlatformHelper.StripSpecialSymbols(r.Title))))
                continue;

            result.Add(new LocalGameCardVm
            {
                Title         = r.Title,
                Platform      = "PC",
                CoverGradient = r.IsInstalledGame ? "#0d2137,#163d5e" : "#2d1b00,#5c3800",
                SourceRepack  = r,
            });
        }

        var cloudByPlatformTitleId = allGames
            .Where(g => !string.IsNullOrEmpty(g.TitleId))
            .GroupBy(g => PlatformHelper.NormalizePlatform(g.Platform), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(
                grp => grp.Key,
                grp => new HashSet<string>(grp.Select(g => g.TitleId!), StringComparer.OrdinalIgnoreCase),
                StringComparer.OrdinalIgnoreCase);

        foreach (var r in roms)
        {
            if (!string.IsNullOrEmpty(r.TitleId) &&
                cloudByPlatformTitleId.TryGetValue(PlatformHelper.NormalizePlatform(r.Platform), out var cloudTitleIds) &&
                cloudTitleIds.Contains(r.TitleId))
                continue;

            if (cloudByPlatform.TryGetValue(PlatformHelper.NormalizePlatform(r.Platform), out var cloudTitles) &&
                (cloudTitles.Contains(r.Title) ||
                 cloudTitles.Any(ct => string.Equals(
                     PlatformHelper.NormalizeTitleForComparison(ct),
                     PlatformHelper.NormalizeTitleForComparison(r.Title),
                     StringComparison.OrdinalIgnoreCase))))
                continue;

            result.Add(new LocalGameCardVm
            {
                Title         = r.Title,
                Platform      = r.Platform,
                CoverGradient = "#0d1f3c,#1a3264",
                SourceRom     = r,
                PlaytimeLabel = FormatPlaytime(Services.PlaytimeService.GetTotalMinutes(r.Platform, r.Title)),
            });
        }

        return result;
    }

    /// <summary>
    /// Pure (no side-effects) version of platform-list building.
    /// Returns an ordered, distinct list of platform names (without "All").
    /// Safe to call from a background thread.
    /// </summary>
    private static List<string> BuildPlatformList(
        List<GameLauncher.Models.Game> allGames,
        List<LocalGame> localGames,
        List<LocalRepack> repacks,
        List<LocalRom> roms)
    {
        return allGames
            .Select(g => PlatformHelper.NormalizePlatform(g.Platform))
            .Concat(roms.Select(r => r.Platform))
            .Concat(localGames.Select(_ => "PC"))
            .Concat(repacks.Select(_ => "PC"))
            .Where(p => !string.IsNullOrEmpty(p))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(p => p)
            .ToList();
    }

    /// <summary>Rebuilds the Platforms filter list from all game sources combined.</summary>
    private void RebuildPlatforms()
    {
        var current = FilterPlatform;

        var platforms = _allGames
            .Select(g => GameLauncher.Models.PlatformHelper.NormalizePlatform(g.Platform))
            .Concat(_allRoms.Select(r => r.Platform))
            .Concat(_allLocalGames.Select(_ => "PC"))
            .Concat(_allRepacks.Select(_ => "PC"))
            .Where(p => !string.IsNullOrEmpty(p))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(p => p)
            .ToList();

        Platforms.Clear();
        Platforms.Add("All");
        foreach (var p in platforms)
            Platforms.Add(p);

        // Restore or reset the filter selection
        FilterPlatform = Platforms.Contains(current) ? current : "All";

        // Rebuild rich platform chips with game counts
        RebuildPlatformChips();

        // Update total count: cloud + local games + repacks + roms
        TotalGames = _allGames.Count + _allLocalGames.Count + _allRepacks.Count + _allRoms.Count;
    }

    /// <summary>Rebuilds PlatformChips from the current Platforms list with counts.</summary>
    private void RebuildPlatformChips()
    {
        // Build a count map: how many games per platform
        var countMap = _allGames
            .GroupBy(g => GameLauncher.Models.PlatformHelper.NormalizePlatform(g.Platform),
                     StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.Count(), StringComparer.OrdinalIgnoreCase);

        foreach (var r in _allRoms)
        {
            countMap.TryGetValue(r.Platform, out int existing);
            countMap[r.Platform] = existing + 1;
        }
        int pcCount = _allLocalGames.Count + _allRepacks.Count;
        if (pcCount > 0)
        {
            countMap.TryGetValue("PC", out int existingPc);
            countMap["PC"] = existingPc + pcCount;
        }

        int total = countMap.Values.Sum();

        PlatformChips.Clear();
        PlatformChips.Add(new PlatformChipVm("All", total, FilterPlatform == "All"));
        foreach (var p in Platforms.Skip(1))
        {
            countMap.TryGetValue(p, out int count);
            PlatformChips.Add(new PlatformChipVm(p, count, FilterPlatform == p));
        }
    }

    private System.Threading.CancellationTokenSource? _searchCts;

    /// <summary>
    /// Typing in the search box: waits for a short pause, filters off the UI thread and then
    /// applies the result as a minimal diff so existing cards are reused instead of rebuilt.
    /// </summary>
    private async System.Threading.Tasks.Task ApplySearchDebouncedAsync()
    {
        _searchCts?.Cancel();
        var cts = _searchCts = new System.Threading.CancellationTokenSource();
        var ct = cts.Token;
        try
        {
            await System.Threading.Tasks.Task.Delay(120, ct);
            string search = SearchText, plat = FilterPlatform, install = FilterInstallStatus;
            var stores = SelectedStores.ToList();
            var platforms = SelectedPlatforms.ToList();
            var all = _allMyGames.ToList();
            var filtered = await System.Threading.Tasks.Task.Run(
                () => ComputeFilteredMyGames(all, plat, search, install, stores, platforms), ct);
            if (ct.IsCancellationRequested) return;
            ApplyFilter(filtered);
        }
        catch (OperationCanceledException) { }
    }

    private void ApplyFilter(List<LocalGameCardVm>? precomputedMyGames = null)
    {
        _searchCts?.Cancel();
        var search         = SearchText;
        var plat           = FilterPlatform;
        var installStatus  = FilterInstallStatus;

        // ── Cloud games section is now part of the unified list ───────────────
        // FilteredGames is kept for backwards compat but is always empty.
        FilteredGames.Clear();

        // ── Local installed games — kept for legacy detail-view routing ───────
        FilteredLocalGames.Clear();
        if (plat == "All" || string.Equals(plat, "PC", StringComparison.OrdinalIgnoreCase))
        {
            var localResults = _allLocalGames.AsEnumerable();
            if (!string.IsNullOrWhiteSpace(search))
                localResults = localResults.Where(g =>
                    g.Title.Contains(search, StringComparison.OrdinalIgnoreCase));
            foreach (var g in localResults.OrderBy(g => g.Title))
                FilteredLocalGames.Add(g);
        }
        HasLocalGames = FilteredLocalGames.Count > 0;

        // ── Repacks — kept for legacy routing ────────────────────────────────
        FilteredRepacks.Clear();
        if (plat == "All" || string.Equals(plat, "PC", StringComparison.OrdinalIgnoreCase))
        {
            var repackResults = _allRepacks.AsEnumerable();
            if (!string.IsNullOrWhiteSpace(search))
                repackResults = repackResults.Where(r =>
                    r.Title.Contains(search, StringComparison.OrdinalIgnoreCase));
            foreach (var r in repackResults.OrderBy(r => r.Title))
                FilteredRepacks.Add(r);
        }
        HasRepacks = FilteredRepacks.Count > 0;

        // ── ROMs — kept for legacy routing ────────────────────────────────────
        FilteredRoms.Clear();
        var romResults = _allRoms.AsEnumerable();
        if (plat != "All")
            romResults = romResults.Where(r =>
                string.Equals(r.Platform, plat, StringComparison.OrdinalIgnoreCase));
        if (!string.IsNullOrWhiteSpace(search))
            romResults = romResults.Where(r =>
                r.Title.Contains(search, StringComparison.OrdinalIgnoreCase));
        foreach (var r in romResults.OrderBy(r => r.Title))
            FilteredRoms.Add(r);
        HasRoms = FilteredRoms.Count > 0;

        // ── Unified My Games (Cloud + LocalGames + Repacks + ROMs) ───────────
        // Refresh playtime labels on cloud game cards so they reflect the latest
        // PlaytimeMinutes values (which may have been updated by ApplyCloudPlaytimeAsync
        // after the cards were initially built). Only cloud cards need this — local game
        // and ROM cards source their playtime from PlaytimeService directly.
        foreach (var card in _allMyGames)
        {
            if (card.SourceCloudGame != null)
                card.PlaytimeLabel = FormatPlaytime(card.SourceCloudGame.PlaytimeMinutes);
        }

        // Build the filtered list then replace the collection with a single Reset
        // notification.  This avoids firing N CollectionChanged events for a large library
        // which would cause the UI to freeze during background cloud syncs.
        var filtered = precomputedMyGames
            ?? ComputeFilteredMyGames(_allMyGames, plat, search, installStatus, SelectedStores, SelectedPlatforms);
        FilteredMyGames.SyncTo(filtered);
        HasMyGames = FilteredMyGames.Count > 0;
        ResetGameFocusAfterRebuild();

        TotalGames = _allMyGames.Count;
    }

    /// <summary>
    /// Lightweight update that refreshes only the <see cref="LocalGameCardVm.PlaytimeLabel"/>
    /// on existing cloud-game cards without triggering a full library rebuild.
    /// Use this instead of <see cref="Load"/> when the only changes are playtime values
    /// (e.g. after a cloud sync that reports only <c>playtimeChanged</c>), to keep the
    /// UI thread responsive.
    /// </summary>
    public void UpdatePlaytimeLabels(IReadOnlyList<Game> updatedGames)
    {
        // Build a fast lookup by normalised platform||title
        var byKey = new Dictionary<string, Game>(StringComparer.OrdinalIgnoreCase);
        foreach (var g in updatedGames)
            byKey[$"{PlatformHelper.NormalizePlatform(g.Platform).ToLowerInvariant()}||{g.Title.ToLowerInvariant()}"] = g;

        foreach (var card in _allMyGames)
        {
            if (card.SourceCloudGame == null) continue;
            string key = $"{card.Platform.ToLowerInvariant()}||{card.Title.ToLowerInvariant()}";
            if (byKey.TryGetValue(key, out var updated))
            {
                card.SourceCloudGame.PlaytimeMinutes = updated.PlaytimeMinutes;
                card.SourceCloudGame.LastPlayedAt    = updated.LastPlayedAt;
                card.PlaytimeLabel = FormatPlaytime(updated.PlaytimeMinutes);
            }
        }

        // Update _allGames reference so subsequent rebuilds use the new playtime values
        _allGames = updatedGames is List<Game> list ? list : updatedGames.ToList();
    }

    /// <summary>
    /// Formats a playtime value (minutes) into a short human-readable label.
    /// Returns an empty string when minutes is zero or negative.
    /// </summary>
    private static string FormatPlaytime(int minutes)
    {
        if (minutes <= 0) return "";
        if (minutes < 60) return $"{minutes}m";
        int hours = minutes / 60;
        int mins  = minutes % 60;
        return mins > 0 ? $"{hours}h {mins}m" : $"{hours}h";
    }
}

/// <summary>
/// An <see cref="ObservableCollection{T}"/> that adds a <see cref="Reset"/> method for
/// bulk replacement.  <see cref="Reset"/> replaces all items and fires a single
/// <c>CollectionChanged</c> event with <c>NotifyCollectionChangedAction.Reset</c> rather
/// than one event per item.  This prevents the UI from freezing when a large library is
/// rebuilt during a background cloud sync.
/// </summary>
public sealed class BulkObservableCollection<T> : ObservableCollection<T>
{
    /// <summary>
    /// Replaces the entire contents of this collection with <paramref name="items"/>,
    /// firing exactly one <c>CollectionChanged(Reset)</c> notification.
    /// Must be called on the UI thread.
    /// </summary>
    public void Reset(IEnumerable<T> items)
    {
        Items.Clear();
        foreach (var item in items)
            Items.Add(item);
        OnPropertyChanged(new PropertyChangedEventArgs("Count"));
        OnPropertyChanged(new PropertyChangedEventArgs("Item[]"));
        OnCollectionChanged(new NotifyCollectionChangedEventArgs(NotifyCollectionChangedAction.Reset));
    }

    /// <summary>
    /// Makes this collection equal to <paramref name="target"/> with the fewest notifications:
    /// removes/inserts only the differences when the shared items keep their order (so the
    /// UI reuses existing controls), otherwise falls back to <see cref="Reset"/>.
    /// Must be called on the UI thread.
    /// </summary>
    public void SyncTo(IReadOnlyList<T> target)
    {
        var inTarget = new HashSet<T>(target);
        var kept = new HashSet<T>();
        foreach (var item in Items) if (inTarget.Contains(item)) kept.Add(item);

        int removals = Items.Count - kept.Count;
        int inserts = target.Count - kept.Count;
        bool sameOrder = true;
        if (removals + inserts <= target.Count)
        {
            int k = 0;
            foreach (var item in Items)
            {
                if (!kept.Contains(item)) continue;
                while (k < target.Count && !kept.Contains(target[k])) k++;
                if (k >= target.Count || !EqualityComparer<T>.Default.Equals(target[k], item)) { sameOrder = false; break; }
                k++;
            }
        }
        if (removals + inserts > target.Count || !sameOrder) { Reset(target); return; }

        for (int i = Items.Count - 1; i >= 0; i--)
            if (!kept.Contains(Items[i])) RemoveAt(i);
        for (int i = 0; i < target.Count; i++)
            if (i >= Count || !EqualityComparer<T>.Default.Equals(Items[i], target[i])) Insert(i, target[i]);
    }
}

/// <summary>A platform filter chip shown above the library grid.</summary>
public partial class PlatformChipVm : ViewModelBase
{
    public string Name       { get; }
    public string Icon       { get; }
    public bool   HasIcon    => !string.IsNullOrEmpty(Icon);
    public int    GameCount  { get; }

    [ObservableProperty] private bool _isSelected;

    public PlatformChipVm(string name, int count, bool selected = false)
    {
        Name       = name;
        GameCount  = count;
        IsSelected = selected;
        Icon       = PlatformChipVm.GetIcon(name);
    }

    public static string GetIcon(string platform) => platform switch
    {
        "All"       => "🌐",
        "PC"        => "🖥",
        "PS1"       => "🎮",
        "PS2"       => "🎮",
        "PS3"       => "🎮",
        "PS4"       => "🎮",
        "PS5"       => "🎮",
        "PSP"       => "🎮",
        "PS Vita"   => "🎮",
        "Xbox 360"  => "🟢",
        "Xbox One"  => "🟢",
        "Switch"    => "🕹",
        "GameCube"  => "🟣",
        "Wii"       => "🟣",
        _           => "",
    };
}
