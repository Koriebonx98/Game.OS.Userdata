using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using GameLauncher.Models;
using GameLauncher.Services;

namespace GameLauncher.ViewModels;

public partial class DashboardViewModel : ViewModelBase
{
    private readonly DispatcherTimer _wiiClockTimer;

    public DashboardViewModel()
    {
        _wiiClockTimer = new DispatcherTimer
        {
            Interval = TimeSpan.FromSeconds(30)
        };
        _wiiClockTimer.Tick += (_, _) =>
        {
            OnPropertyChanged(nameof(WiiClockTime));
            OnPropertyChanged(nameof(WiiClockDate));
            OnPropertyChanged(nameof(SteamClockTime));
        };
        _wiiClockTimer.Start();
        Options.PropertyChanged += (_, _) => { UpdateFocusedCard(); ClampSteamFocus(); if (Options.Design != _kineticDesign) RebuildKineticTiles(); };
    }

    [ObservableProperty] private UserProfile _profile = new();
    [ObservableProperty] private string _greeting = "";
    [ObservableProperty] private int _gamesCount;
    [ObservableProperty] private int _achievementsCount;
    [ObservableProperty] private int _platformsCount;
    [ObservableProperty] private string _totalPlaytimeLabel = "";
    public string WiiClockTime => DateTime.Now.ToString("H:mm");
    public string WiiClockDate => DateTime.Now.ToString("ddd M/d");
    public string SteamClockTime => DateTime.Now.ToString("h:mm tt").ToLowerInvariant();
    public string SteamProfileInitial =>
        string.IsNullOrWhiteSpace(Profile.Username) ? "?" : Profile.Username[..1].ToUpperInvariant();

    // Hero featured / last-played game
    [ObservableProperty] private StoreGame? _featuredGame;
    [ObservableProperty] private string     _featuredGradient  = "#1a1a2e,#16213e";
    [ObservableProperty] private string     _featuredBadgeText = "⭐  FEATURED";
    [ObservableProperty] private bool       _isFeaturedLastPlayed;

    // References used to route the hero button click to the correct detail view
    private Game?            _heroCloudGame;
    private LocalGameCardVm? _heroLocalCard;

    // ── Constants ────────────────────────────────────────────────────────────
    /// <summary>Maximum number of games shown in "Continue Playing" and hero last-played lookup.</summary>
    private const int MaxRecentGames = 8;
    /// <summary>Maximum number of recent games shown in the PS5 top strip.</summary>
    private const int MaxPs5RecentGames = 5;
    /// <summary>Maximum number of local cards shown in the XB360 "Games Library" strip.</summary>
    private const int MaxLibraryGames = 12;
    /// <summary>Default card gradient used for cloud/activity-only game cards without a cover image.</summary>
    private const string DefaultCloudCardGradient = "#0d2137,#163d5e";

    // Recently added / played (cloud + local combined)
    public ObservableCollection<Game> RecentGames { get; } = new();
    /// <summary>True when there are recently detected local ROMs or installed games to show.</summary>
    [ObservableProperty] private bool _hasRecentLocalGames;
    public ObservableCollection<LocalGameCardVm> RecentLocalGames { get; } = new();
    public ObservableCollection<LocalGameCardVm> Ps5RecentGames { get; } = new();
    /// <summary>Placeholder outlined slots after the Switch dashboard's tiles (the Switch shows empty slots).</summary>
    public ObservableCollection<int> SwitchEmptySlots { get; } = new();
    public ObservableCollection<LocalGameCardVm> SteamRecentSideGames { get; } = new();
    /// <summary>True when there are local Game.OS games available for the XB360 "Games Library" strip.</summary>
    [ObservableProperty] private bool _hasLocalLibraryGames;
    public ObservableCollection<LocalGameCardVm> LocalLibraryGames { get; } = new();
    [ObservableProperty] private string _steamHeroMetaText = "";

    // Recent achievements
    public ObservableCollection<Achievement> RecentAchievements { get; } = new();
    public bool HasNoRecentAchievements => RecentAchievements.Count == 0;
    public ObservableCollection<SteamDashboardNewsTileVm> SteamNewsTiles { get; } = new();

    // ── Friends (online friends shown in the dashboard) ────────────────────
    /// <summary>Online friends to display in dashboard friend tiles.</summary>
    public ObservableCollection<FriendPresenceVm> OnlineFriends { get; } = new();
    [ObservableProperty] private bool _hasDashboardFriends;
    [ObservableProperty] private int  _onlineFriendsCount;

    /// <summary>
    /// Called by MainViewModel whenever the friends list is refreshed so the
    /// dashboard can show up-to-date presence data without requiring a reload.
    /// </summary>
    public void UpdateFriends(IReadOnlyList<FriendPresenceVm> allFriends)
    {
        OnlineFriends.Clear();
        foreach (var f in allFriends.Where(f => f.IsOnline))
            OnlineFriends.Add(f);
        OnlineFriendsCount   = OnlineFriends.Count;
        HasDashboardFriends  = OnlineFriends.Count > 0;
        if (SteamTab == 1) RebuildSteamShelf();
    }

    /// <summary>Invoked when the user clicks a game card to open the detail overlay.</summary>
    public Action<Game>?            OnOpenDetail        { get; set; }
    public Action<StoreGame>?       OnOpenStoreDetail   { get; set; }
    /// <summary>Opens the store filtered to a franchise (the shelf's "All" tile).</summary>
    public Action<string>?          OnShowRelatedAll    { get; set; }
    public Action<LocalGameCardVm>? OnOpenLocalDetail   { get; set; }
    /// <summary>
    /// Invoked when the user clicks "Continue Playing" on the hero banner.
    /// The card is the most-recently played local game; the handler should launch
    /// the game directly without opening the detail overlay.
    /// </summary>
    public Action<LocalGameCardVm>? OnContinuePlaying   { get; set; }

    public void Load(UserProfile profile, List<Game> library, List<Achievement> achievements,
                     IReadOnlyList<LocalGameCardVm>? localCards = null)
    {
        var snap = PlaytimeService.TakeSnapshot();
        Profile           = profile;
        _libraryGames     = library;
        _allAchievements  = achievements;
        AchievementsCount = achievements.Count;
        PlatformsCount    = library.Select(g => g.Platform).Distinct().Count();

        DevLogService.Log($"[Dashboard] Load: user='{profile.Username}'  games={library.Count}  achievements={achievements.Count}  localCards={localCards?.Count ?? 0}  platforms={PlatformsCount}");

        // Total playtime across all games — show days/hours/minutes breakdown.
        // Include cloud library games AND local-only games (not in the cloud library) so that
        // PC games tracked only by the scanner are counted towards the total playtime.
        int totalMinutes = library.Sum(g => g.PlaytimeMinutes);

        if (localCards != null)
        {
            // Build a set of lowercase "platform||title" keys already counted from the cloud library
            // to avoid double-counting games that appear in both the library and local cards.
            var cloudKeys = new HashSet<string>(
                library.Select(g => $"{g.Platform.ToLowerInvariant()}||{g.Title.ToLowerInvariant()}"));

            foreach (var c in localCards)
            {
                // Use EffectiveTitle (resolved via DB enrichment) so that TitleID-named ROMs
                // (e.g. "CUSA00572" → "God of War") are correctly matched against cloud titles.
                string key = $"{c.Platform.ToLowerInvariant()}||{c.EffectiveTitle.ToLowerInvariant()}";
                if (cloudKeys.Contains(key)) continue; // already counted via the library entry
                // Use the larger of local and cloud playtime so cross-device sessions are counted.
                int localMins = snap.LocalMinutes(c.Platform, c.EffectiveTitle);
                int cloudMins = snap.CloudMinutes(c.Platform, c.EffectiveTitle);
                totalMinutes += Math.Max(localMins, cloudMins);
            }
        }

        // Also count activity-only games (played on another device, not in the library or local cards)
        // so the total playtime stat includes cross-device sessions for all tracked games.
        {
            var countedKeys = BuildGameKeySet(library, localCards);
            foreach (var (platform, title, minutes, _) in snap.CloudTotals
                .Where(t => t.Minutes > 0))
            {
                if (!countedKeys.Contains($"{platform.ToLowerInvariant()}||{title.ToLowerInvariant()}"))
                    totalMinutes += minutes;
            }
        }

        if (totalMinutes <= 0)
        {
            TotalPlaytimeLabel = "0m";
        }
        else
        {
            int days  = totalMinutes / 1440;
            int hours = (totalMinutes % 1440) / 60;
            int mins  = totalMinutes % 60;
            if (days > 0)
                TotalPlaytimeLabel = mins > 0 ? $"{days}d {hours}h {mins}m" : $"{days}d {hours}h";
            else if (hours > 0)
                TotalPlaytimeLabel = mins > 0 ? $"{hours}h {mins}m" : $"{hours}h";
            else
                TotalPlaytimeLabel = $"{mins}m";
        }

        string hour = System.DateTime.Now.Hour switch
        {
            < 12 => "Good morning",
            < 17 => "Good afternoon",
            _    => "Good evening"
        };
        Greeting = $"{hour}, {profile.Username}!";
        OnPropertyChanged(nameof(WiiClockTime));
        OnPropertyChanged(nameof(WiiClockDate));
        OnPropertyChanged(nameof(SteamClockTime));
        OnPropertyChanged(nameof(SteamProfileInitial));

        // Recently Played — only games that have actually been played (have LastPlayedAt set)
        // Parse ISO 8601 strings to DateTime for correct chronological comparison.
        static DateTime ParseDate(string? s) =>
            DateTime.TryParse(s, null, System.Globalization.DateTimeStyles.RoundtripKind, out var dt)
                ? dt : DateTime.MinValue;

        RecentGames.Clear();
        var recentlyPlayed = library
            .Where(g => !string.IsNullOrEmpty(g.LastPlayedAt))
            .OrderByDescending(g => ParseDate(g.LastPlayedAt))
            .Take(MaxRecentGames)
            .ToList();
        foreach (var g in recentlyPlayed)
            RecentGames.Add(g);

        RecentAchievements.Clear();
        foreach (var a in achievements.OrderByDescending(a => ParseDate(a.UnlockedAt)).Take(4))
            RecentAchievements.Add(a);
        OnPropertyChanged(nameof(HasNoRecentAchievements));

        // ── Continue Playing ──────────────────────────────────────────────────
        // Built from the cloud activity log as the single source of truth so that
        // the list matches the website's recently-played order on every device.
        // Device A and Device B see the same game order regardless of which games
        // are locally installed on each machine — just like Xbox / PlayStation.
        RecentLocalGames.Clear();
        var addedKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // Build quick-lookup maps so we can resolve each activity entry to a
        // locally-installed card or a cloud-library game without an O(n²) scan.
        var localCardMap = new Dictionary<string, LocalGameCardVm>(StringComparer.OrdinalIgnoreCase);
        if (localCards != null)
            foreach (var c in localCards)
                localCardMap[$"{c.Platform.ToLowerInvariant()}||{c.EffectiveTitle.ToLowerInvariant()}"] = c;

        var cloudGameMap = new Dictionary<string, Game>(StringComparer.OrdinalIgnoreCase);
        foreach (var g in library)
            cloudGameMap[$"{g.Platform.ToLowerInvariant()}||{g.Title.ToLowerInvariant()}"] = g;

        // Step 1 — currently-running games are always pinned at the top regardless of
        // their position in the activity log.
        if (localCards != null)
        {
            foreach (var c in localCards.Where(
                c => PlaytimeService.IsBeingTracked(c.Platform, c.EffectiveTitle)))
            {
                c.PlaytimeLabel = "▶ Playing now";
                RecentLocalGames.Add(c);
                addedKeys.Add($"{c.Platform.ToLowerInvariant()}||{c.EffectiveTitle.ToLowerInvariant()}");
            }
        }

        // Step 2 — merge activity-log entries (all devices) with any cloud-library games
        // that have playtime but pre-date the activity log, then sort globally by the
        // cloud last-played timestamp so the order is identical to the website.
        var cloudEntries = snap.CloudTotals
            .Where(t => t.Minutes > 0 && !string.IsNullOrEmpty(t.LastPlayed))
            .ToList();

        // Build an O(1) lookup set so the legacy-entry filter below is O(n) not O(n²).
        var cloudEntryKeys = new HashSet<string>(
            cloudEntries.Select(c => $"{c.Platform.ToLowerInvariant()}||{c.Title.ToLowerInvariant()}"),
            StringComparer.OrdinalIgnoreCase);

        // Include cloud-library games whose playtime was recorded before the activity log
        // existed (legacy data). They use LastPlayedAt from games.json as their timestamp.
        var legacyLibraryEntries = library
            .Where(g => g.PlaytimeMinutes > 0 && !string.IsNullOrEmpty(g.LastPlayedAt))
            .Where(g => !cloudEntryKeys.Contains(
                $"{g.Platform.ToLowerInvariant()}||{g.Title.ToLowerInvariant()}"))
            .Select(g => (Platform: g.Platform, Title: g.Title,
                          Minutes: g.PlaytimeMinutes, LastPlayed: g.LastPlayedAt!));

        // Single globally-sorted stream: activity log + legacy library entries
        var allEntries = cloudEntries
            .Concat(legacyLibraryEntries)
            .OrderByDescending(t => ParseDate(t.LastPlayed));

        foreach (var (platform, title, minutes, lastPlayed) in allEntries)
        {
            if (RecentLocalGames.Count >= MaxRecentGames) break;

            var key = $"{platform.ToLowerInvariant()}||{title.ToLowerInvariant()}";
            if (addedKeys.Contains(key)) continue;
            addedKeys.Add(key);

            // Prefer a locally-installed card (can be launched directly).
            if (localCardMap.TryGetValue(key, out var localCard))
            {
                int localMins = snap.LocalMinutes(platform, title);
                localCard.PlaytimeLabel = FormatMinutes(Math.Max(localMins, minutes));
                RecentLocalGames.Add(localCard);
                continue;
            }

            // Fall back to a cloud-library entry (has cover art and metadata).
            if (cloudGameMap.TryGetValue(key, out var cloudGame))
            {
                var card = new LocalGameCardVm
                {
                    Title           = cloudGame.Title,
                    Platform        = cloudGame.Platform,
                    CoverUrl        = cloudGame.CoverUrl,
                    CoverGradient   = cloudGame.CoverGradient ?? DefaultCloudCardGradient,
                    SourceCloudGame = cloudGame,
                    IsInstalledLocal = false,
                };
                card.PlaytimeLabel = FormatMinutes(Math.Max(cloudGame.PlaytimeMinutes, minutes));
                RecentLocalGames.Add(card);
                continue;
            }

            // Activity-only game: played on another device, not installed here.
            // Show a placeholder card so the list mirrors the website timeline.
            var syntheticGame = new Game
            {
                Title           = title,
                Platform        = platform,
                PlaytimeMinutes = minutes,
                LastPlayedAt    = lastPlayed,
            };
            var activityCard = new LocalGameCardVm
            {
                Title           = title,
                Platform        = platform,
                CoverGradient   = DefaultCloudCardGradient,
                SourceCloudGame = syntheticGame,
                IsInstalledLocal = false,
            };
            activityCard.PlaytimeLabel = FormatMinutes(minutes);
            RecentLocalGames.Add(activityCard);
        }

        // Step 3 — local-only games with playtime that have not yet been synced to the
        // cloud (e.g. offline sessions). Append them after the cloud-sorted entries.
        if (localCards != null && RecentLocalGames.Count < MaxRecentGames)
        {
            foreach (var c in localCards
                .Where(c => snap.LocalMinutes(c.Platform, c.EffectiveTitle) > 0
                         && !addedKeys.Contains(
                             $"{c.Platform.ToLowerInvariant()}||{c.EffectiveTitle.ToLowerInvariant()}"))
                .OrderByDescending(c => snap.LocalLastPlayed(c.Platform, c.EffectiveTitle))
                .Take(MaxRecentGames - RecentLocalGames.Count))
            {
                c.PlaytimeLabel = FormatMinutes(
                    snap.LocalMinutes(c.Platform, c.EffectiveTitle));
                RecentLocalGames.Add(c);
                addedKeys.Add($"{c.Platform.ToLowerInvariant()}||{c.EffectiveTitle.ToLowerInvariant()}");
            }
        }

        HasRecentLocalGames = RecentLocalGames.Count > 0;

        Ps5RecentGames.Clear();
        foreach (var card in RecentLocalGames.Take(MaxPs5RecentGames))
            Ps5RecentGames.Add(card);
        SwitchEmptySlots.Clear();
        for (int i = Ps5RecentGames.Count; i < 4; i++) SwitchEmptySlots.Add(i);
        _defaultFocusSet = false; // re-seeded after the hero is resolved

        LocalLibraryGames.Clear();
        if (localCards != null)
        {
            foreach (var c in localCards
                .OrderByDescending(c => snap.LocalLastPlayed(c.Platform, c.EffectiveTitle))
                .ThenBy(c => c.EffectiveTitle)
                .Take(MaxLibraryGames))
            {
                LocalLibraryGames.Add(c);
            }
        }
        HasLocalLibraryGames = LocalLibraryGames.Count > 0;
        RebuildWiiPages();

        // ── Hero / Featured ───────────────────────────────────────────────────
        // Show the most recently played game (local, cloud library, or activity-only)
        // as the hero.  Fall back to the highest-rated store game when nothing has
        // been played yet.

        _heroCloudGame  = null;
        _heroLocalCard  = null;

        // Most recently played cloud library game
        var lastCloud = library
            .Where(g => !string.IsNullOrEmpty(g.LastPlayedAt))
            .OrderByDescending(g => ParseDate(g.LastPlayedAt))
            .FirstOrDefault();

        // Most recently played local card (locally installed ROMs / PC games)
        LocalGameCardVm? lastLocal = null;
        DateTime         lastLocalTime = DateTime.MinValue;
        if (localCards != null)
        {
            foreach (var c in localCards.Where(c =>
                snap.LocalMinutes(c.Platform, c.EffectiveTitle) > 0
                || snap.CloudMinutes(c.Platform, c.EffectiveTitle) > 0))
            {
                var localAt = snap.LocalLastPlayed(c.Platform, c.EffectiveTitle);
                var cloudAt = snap.CloudLastPlayed(c.Platform, c.EffectiveTitle);
                var t = localAt >= cloudAt ? localAt : cloudAt;
                if (t > lastLocalTime) { lastLocalTime = t; lastLocal = c; }
            }
        }

        // Most recently played activity-only game — played on another device, not present
        // in this device's cloud library (games.json) or local scan results.
        // These are always in _cloudTotals after ApplyCloudPlaytimeAsync runs.
        Game?    lastActivityGame = null;
        DateTime lastActivityTime = DateTime.MinValue;
        {
            var libAndLocalKeys = BuildGameKeySet(library, localCards);
            foreach (var (platform, title, minutes, lastPlayed) in snap.CloudTotals
                .Where(t => t.Minutes > 0 && !string.IsNullOrEmpty(t.LastPlayed)))
            {
                if (libAndLocalKeys.Contains(
                        $"{platform.ToLowerInvariant()}||{title.ToLowerInvariant()}")) continue;
                var t = ParseDate(lastPlayed);
                if (t > lastActivityTime)
                {
                    lastActivityTime = t;
                    lastActivityGame = new Game
                    {
                        Title           = title,
                        Platform        = platform,
                        PlaytimeMinutes = minutes,
                        LastPlayedAt    = lastPlayed,
                    };
                }
            }
        }

        DateTime lastCloudTime = lastCloud != null ? ParseDate(lastCloud.LastPlayedAt) : DateTime.MinValue;

        if (lastLocal != null && lastLocalTime >= lastCloudTime
                              && lastLocalTime >= lastActivityTime
                              && lastLocalTime > DateTime.MinValue)
        {
            // A local game was played more recently than any cloud or activity-only game
            _heroLocalCard = lastLocal;
            FeaturedGame = new StoreGame
            {
                Title         = lastLocal.EffectiveTitle,
                Platform      = lastLocal.Platform,
                Description   = "",
                CoverUrl      = lastLocal.CoverUrl,
                CoverGradient = lastLocal.CoverGradient,
            };
            FeaturedGradient      = lastLocal.CoverGradient;
            FeaturedBadgeText     = "▶  LAST PLAYED";
            IsFeaturedLastPlayed  = true;
            DevLogService.Log($"[Dashboard] FeaturedGame = local '{lastLocal.EffectiveTitle}' ({lastLocal.Platform}) — last played {lastLocalTime:yyyy-MM-dd HH:mm:ss}");
        }
        else if (lastActivityGame != null && lastActivityTime > lastCloudTime
                                          && lastActivityTime > DateTime.MinValue)
        {
            // An activity-only game (played on another device, not in this device's library
            // or local scan) is the most recently played game.
            // Route through _heroCloudGame so clicking "Continue Playing" opens the detail
            // overlay (via OpenDetailFromGame) with proper enrichment — the same path used
            // for cloud library games that are not locally installed.
            _heroCloudGame = lastActivityGame;
            FeaturedGame = new StoreGame
            {
                Title         = lastActivityGame.Title,
                Platform      = lastActivityGame.Platform,
                Description   = "",
                CoverGradient = DefaultCloudCardGradient,
            };
            FeaturedGradient      = DefaultCloudCardGradient;
            FeaturedBadgeText     = "▶  LAST PLAYED";
            IsFeaturedLastPlayed  = true;
            DevLogService.Log($"[Dashboard] FeaturedGame = activity-only '{lastActivityGame.Title}' ({lastActivityGame.Platform}) — last played {lastActivityTime:yyyy-MM-dd HH:mm:ss}");
        }
        else if (lastCloud != null && lastCloudTime > DateTime.MinValue)
        {
            // A cloud library game was played more recently
            _heroCloudGame = lastCloud;
            FeaturedGame = new StoreGame
            {
                Title         = lastCloud.Title,
                Platform      = lastCloud.Platform,
                Genre         = lastCloud.Genre ?? "",
                Description   = lastCloud.Description ?? "",
                CoverUrl      = lastCloud.CoverUrl,
                CoverGradient = lastCloud.CoverGradient ?? "#1a1a2e,#16213e",
                Price         = lastCloud.Price ?? "",
                AchievementsUrl = lastCloud.AchievementsUrl,
                TrailerUrl    = lastCloud.TrailerUrl,
            };
            FeaturedGradient      = lastCloud.CoverGradient ?? "#1a1a2e,#16213e";
            FeaturedBadgeText     = "▶  LAST PLAYED";
            IsFeaturedLastPlayed  = true;
            DevLogService.Log($"[Dashboard] FeaturedGame = cloud '{lastCloud.Title}' ({lastCloud.Platform}) — last played {lastCloudTime:yyyy-MM-dd HH:mm:ss}");
        }
        else
        {
            // Nothing played yet — show highest-rated store game as "FEATURED"
            _heroCloudGame       = null;
            _heroLocalCard       = null;
            FeaturedGame         = GameCatalog.Store.OrderByDescending(s => s.Rating).FirstOrDefault();
            FeaturedGradient     = FeaturedGame?.CoverGradient ?? "#1a1a2e,#16213e";
            FeaturedBadgeText    = "⭐  FEATURED";
            IsFeaturedLastPlayed = false;
            DevLogService.Log($"[Dashboard] FeaturedGame = store fallback '{FeaturedGame?.Title ?? "(none)"}' — no games played yet.");
        }

        ResetDefaultFocus();

        SteamHeroMetaText = IsFeaturedLastPlayed
            ? string.IsNullOrWhiteSpace(_heroLocalCard?.PlaytimeLabel)
                ? "RECENTLY PLAYED"
                : $"▶  {(_heroLocalCard?.PlaytimeLabel ?? "").ToUpperInvariant()}"
            : !string.IsNullOrWhiteSpace(FeaturedGame?.Platform)
                ? FeaturedGame.Platform.ToUpperInvariant()
                : "NEW TO LIBRARY";

        SteamRecentSideGames.Clear();
        IEnumerable<LocalGameCardVm> steamRecentCandidates = RecentLocalGames.Count > 0
            ? RecentLocalGames
            : LocalLibraryGames;

        foreach (var card in steamRecentCandidates)
        {
            bool isHeroLocal = _heroLocalCard != null
                && string.Equals(card.Platform, _heroLocalCard.Platform, StringComparison.OrdinalIgnoreCase)
                && string.Equals(card.EffectiveTitle, _heroLocalCard.EffectiveTitle, StringComparison.OrdinalIgnoreCase);

            bool isHeroCloud = _heroCloudGame != null
                && string.Equals(card.Platform, _heroCloudGame.Platform, StringComparison.OrdinalIgnoreCase)
                && string.Equals(card.EffectiveTitle, _heroCloudGame.Title, StringComparison.OrdinalIgnoreCase);

            if (isHeroLocal || isHeroCloud)
                continue;

            SteamRecentSideGames.Add(card);
            if (SteamRecentSideGames.Count >= 6)
                break;
        }

        SteamNewsTiles.Clear();

        (string? coverUrl, string gradient) ResolveArtwork(string platform, string title)
        {
            var key = $"{platform.ToLowerInvariant()}||{title.ToLowerInvariant()}";
            if (localCardMap.TryGetValue(key, out var card))
                return (card.CoverUrl, card.CoverGradient);
            if (cloudGameMap.TryGetValue(key, out var game))
                return (game.CoverUrl, game.CoverGradient ?? DefaultCloudCardGradient);
            if (FeaturedGame != null &&
                string.Equals(platform, FeaturedGame.Platform, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(title, FeaturedGame.Title, StringComparison.OrdinalIgnoreCase))
                return (FeaturedGame.CoverUrl, FeaturedGame.CoverGradient);
            return (null, DefaultCloudCardGradient);
        }

        foreach (var achievement in RecentAchievements.Take(5))
        {
            var (coverUrl, gradient) = ResolveArtwork(achievement.Platform, achievement.GameTitle);
            SteamNewsTiles.Add(new SteamDashboardNewsTileVm
            {
                Category = "NEWS",
                Title = achievement.Name,
                Action = "profile",
                Subtitle = achievement.GameTitle,
                Meta = achievement.Platform,
                CoverUrl = coverUrl,
                CoverGradient = gradient,
            });
        }

        if (SteamNewsTiles.Count < 5)
        {
            SteamNewsTiles.Add(new SteamDashboardNewsTileVm
            {
                Category = "FRIENDS",
                Action = "friends",
                Title = HasDashboardFriends ? $"{OnlineFriendsCount} friends online" : "Friends are offline",
                Subtitle = HasDashboardFriends ? "Jump into your social hub." : "Invite someone to play.",
                Meta = "SOCIAL",
                CoverGradient = "#1c3c52,#0f2233",
            });
        }

        if (SteamNewsTiles.Count < 5)
        {
            SteamNewsTiles.Add(new SteamDashboardNewsTileVm
            {
                Category = "REGULAR UPDATE",
                Action = "library",
                Title = "Continue your library tour",
                Subtitle = $"{GamesCount} games · {TotalPlaytimeLabel} tracked",
                Meta = "GAME.OS",
                CoverGradient = "#775e13,#1f3250",
            });
        }

        if (SteamNewsTiles.Count < 5)
        {
            SteamNewsTiles.Add(new SteamDashboardNewsTileVm
            {
                Category = "RECOMMENDED",
                Action = "media",
                Title = "Open Movies, TV, or Music",
                Subtitle = "Your media shortcuts live right here.",
                Meta = "MEDIA",
                CoverGradient = "#203860,#101d30",
            });
        }

        if (SteamNewsTiles.Count < 5)
        {
            SteamNewsTiles.Add(new SteamDashboardNewsTileVm
            {
                Category = "NEWS",
                Title = "Open your friends inbox",
                Action = "inbox",
                Subtitle = "Messages, invites, and presence are ready.",
                Meta = "COMMUNITY",
                CoverGradient = "#3A264D,#121E31",
            });
        }

        if (SteamNewsTiles.Count < 5)
        {
            SteamNewsTiles.Add(new SteamDashboardNewsTileVm
            {
                Category = "NEWS",
                Title = "Jump back into the dashboard",
                Subtitle = "Your recent library and activity stay in sync.",
                Meta = "SYNCED",
                CoverGradient = "#3A4B26,#121E31",
            });
        }

        ResetSteamFocus();

        // ── Initialize PS5 focused card ──────────────────────────────────────
        SelectedCardIndex = -1; // Store card is highlighted first
        SwitchBarIndex = -1;
        UpdateFocusedCard();

        // ── Initialize XB360 blade and focus ─────────────────────────────────
        Xb360BladeIndex = 0;
        Xb360ActiveBlade = Xb360Blades[0];
        if (LocalLibraryGames.Count > 0)
        {
            Xb360GameFocusIndex = 0;
            Xb360FocusedGame = LocalLibraryGames[0];
            Xb360HasFocusedGame = true;
            Xb360FocusedGame.IsFocused = true;
        }

        // ── XB360 "Kinetic" mosaic (keeps the current tab) ────────────────────
        RebuildKineticTiles();
    }

    // Keep the original 3-arg overload for backwards compatibility with existing callers.
    public void Load(UserProfile profile, List<Game> library, List<Achievement> achievements)
        => Load(profile, library, achievements, null);

    /// <summary>
    /// Builds a case-insensitive set of "platform||title" keys for all games in
    /// <paramref name="library"/> and all local card titles in <paramref name="localCards"/>.
    /// Used in multiple places to avoid counting or showing the same game twice.
    /// </summary>
    private static HashSet<string> BuildGameKeySet(
        List<Game> library, IReadOnlyList<LocalGameCardVm>? localCards)
    {
        var keys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var g in library)
            keys.Add($"{g.Platform.ToLowerInvariant()}||{g.Title.ToLowerInvariant()}");
        if (localCards != null)
            foreach (var c in localCards)
                keys.Add($"{c.Platform.ToLowerInvariant()}||{c.EffectiveTitle.ToLowerInvariant()}");
        return keys;
    }

    [RelayCommand]
    private void OpenGameDetail(Game? game)
    {
        if (game != null) OnOpenDetail?.Invoke(game);
    }

    [RelayCommand]
    private void OpenLocalGameDetail(LocalGameCardVm? card)
    {
        if (card != null) OnOpenLocalDetail?.Invoke(card);
    }

    [RelayCommand]
    private void OpenFeaturedDetail()
    {
        if (_heroLocalCard != null)
            OnOpenLocalDetail?.Invoke(_heroLocalCard);
        else if (_heroCloudGame != null)
            OnOpenDetail?.Invoke(_heroCloudGame);
        else if (FeaturedGame != null)
            OnOpenStoreDetail?.Invoke(FeaturedGame);
    }

    /// <summary>
    /// Called when the user clicks the "Continue Playing" button on the hero banner.
    /// Invokes <see cref="OnContinuePlaying"/> with the most-recently played local card
    /// so the caller can launch the game immediately without opening the detail view.
    /// Falls back to <see cref="OpenFeaturedDetail"/> for cloud / store featured games.
    /// </summary>
    [RelayCommand]
    private void ContinuePlaying()
    {
        if (_heroLocalCard != null && OnContinuePlaying != null)
            OnContinuePlaying(_heroLocalCard);
        else
            OpenFeaturedDetail();
    }

    private static string FormatMinutes(int minutes)
    {
        if (minutes <= 0) return "";
        int days  = minutes / 1440;
        int hours = (minutes % 1440) / 60;
        int mins  = minutes % 60;
        if (days > 0)
            return mins > 0 ? $"{days}d {hours}h {mins}m" : $"{days}d {hours}h";
        if (hours > 0)
            return mins > 0 ? $"{hours}h {mins}m" : $"{hours}h";
        return $"{mins}m";
    }

    // ── Dashboard card focus / keyboard nav ──────────────────────────────────
    [ObservableProperty] private int _selectedCardIndex = -1;
    [ObservableProperty, NotifyPropertyChangedFor(nameof(Ps6BackdropUrl))] private LocalGameCardVm? _focusedCard;
    [ObservableProperty] private string _focusedCardTitle = "";
    [ObservableProperty] private string _focusedCardPlatform = "";
    [ObservableProperty] private string _focusedCardPlaytime = "";
    [ObservableProperty] private bool _hasFocusedCard;
    public ObservableCollection<Achievement> FocusedCardAchievements { get; } = new();
    public bool HasFocusedCardAchievements => FocusedCardAchievements.Count > 0;
    [ObservableProperty] private string _focusedCardTrophyHeader = "";
    private List<Achievement> _allAchievements = new();

    // ── Highlighted game: completion, full list, captures ───────────────────
    [ObservableProperty] private string _focusedCardAchPercentLabel = "";
    [ObservableProperty] private double _focusedCardAchPercent;
    public ObservableCollection<Achievement> FocusedCardAllAchievements { get; } = new();
    public ObservableCollection<string> FocusedCardCaptures { get; } = new();
    public bool HasFocusedCardCaptures => FocusedCardCaptures.Count > 0;
    [ObservableProperty] private bool _showAchievementList;
    [ObservableProperty] private string _achievementListTitle = "";

    [RelayCommand]
    private void ToggleAchievementList()
    {
        if (!ShowAchievementList && FocusedCardAllAchievements.Count == 0 && FocusedCardAchievements.Count == 0) return;
        ShowAchievementList = !ShowAchievementList;
    }

    [RelayCommand] private void CloseAchievementList() => ShowAchievementList = false;

    private void RefreshFocusedCardExtras(LocalGameCardVm? card)
    {
        ShowAchievementList = false;
        FocusedCardAllAchievements.Clear();
        FocusedCardCaptures.Clear();
        FocusedCardAchPercent = 0;
        FocusedCardAchPercentLabel = "";
        if (card != null)
        {
            var all = _allAchievements
                .Where(a => string.Equals(a.GameTitle, card.EffectiveTitle, StringComparison.OrdinalIgnoreCase))
                .OrderByDescending(a => a.IsUnlocked).ToList();
            foreach (var a in all) FocusedCardAllAchievements.Add(a);
            if (all.Count > 0)
            {
                int done = all.Count(a => a.IsUnlocked);
                FocusedCardAchPercent = 100.0 * done / all.Count;
                FocusedCardAchPercentLabel = $"{done}/{all.Count} · {FocusedCardAchPercent:0}%";
            }
            AchievementListTitle = $"{card.EffectiveTitle} · {Options.AchievementsWord}";
            try
            {
                string dir = CaptureService.GameFolder(card.Platform, card.EffectiveTitle);
                if (Directory.Exists(dir))
                    foreach (var f in Directory.EnumerateFiles(dir, "*.png").OrderByDescending(f => f).Take(4))
                        FocusedCardCaptures.Add(f);
            }
            catch (Exception ex) { DevLogService.Log($"[Dashboard] captures failed: {ex.Message}"); }
        }
        OnPropertyChanged(nameof(HasFocusedCardCaptures));
    }
    /// <summary>Top-rated store title shown as the store brief when the Store tile is highlighted.</summary>
    public StoreGame? StoreBriefGame => GameCatalog.Store.OrderByDescending(g => g.Rating).FirstOrDefault();

    // ── PS5 shelf: recommended games (Store tile) / related games (any game tile) ──
    /// <summary>One card on the PS5 shelf.</summary>
    public sealed partial class ShelfCardVm : ObservableObject
    {
        public StoreGame? Game { get; }
        /// <summary>The trailing "All" tile that opens every related title.</summary>
        public bool IsAll => Game == null;
        public string SeriesQuery { get; }
        public ShelfCardVm(StoreGame game) { Game = game; SeriesQuery = ""; }
        public ShelfCardVm(string seriesQuery) { SeriesQuery = seriesQuery; }
        [ObservableProperty] private bool _isFocused;
    }

    private const int Ps5ShelfSize = 10;
    private const int RelatedShown = 5;
    private List<Game> _libraryGames = new();
    /// <summary>Supplies the store catalog (curated + loaded platform shelves) used for recommendations.</summary>
    public Func<IReadOnlyList<StoreGame>>? StoreCatalogProvider { get; set; }

    public ObservableCollection<ShelfCardVm> Ps5Shelf { get; } = new();
    [ObservableProperty] private string _ps5ShelfTitle = "";
    [ObservableProperty] private bool _hasPs5Shelf;
    private int _ps5ShelfIndex = -1;
    /// <summary>True while the controller highlight is on the shelf rather than the card strip.</summary>
    public bool IsPs5ShelfActive => _ps5ShelfIndex >= 0;

    private IReadOnlyList<StoreGame> StoreCatalog() =>
        StoreCatalogProvider?.Invoke() ?? (IReadOnlyList<StoreGame>)GameCatalog.Store;

    /// <summary>Rebuilds the recommended/related shelf once real games finish loading (no-op while the highlight is on it).</summary>
    public void RefreshShelves() { if (!IsPs5ShelfActive) RefreshPs5Shelf(); if (SteamTab == 1) RebuildSteamShelf(); }

    private void RefreshPs5Shelf()
    {
        ExitPs5Shelf();
        Ps5Shelf.Clear();
        string title = "";
        try
        {
            if (SelectedCardIndex >= 0 && SelectedCardIndex < Ps5RecentGames.Count)
            {
                if (Options.ShowRelated)
                {
                    var card = Ps5RecentGames[SelectedCardIndex];
                    var genre = _libraryGames.FirstOrDefault(g =>
                        string.Equals(g.Title, card.EffectiveTitle, StringComparison.OrdinalIgnoreCase))?.Genre;
                    var series = StoreRecommendations.RelatedSeries(StoreCatalog(), card.Platform, card.EffectiveTitle);
                    if (series.Count > 0)
                    {
                        foreach (var g in series.Take(RelatedShown)) Ps5Shelf.Add(new ShelfCardVm(g));
                        if (series.Count > RelatedShown) Ps5Shelf.Add(new ShelfCardVm(StoreRecommendations.Series(card.EffectiveTitle)));
                        title = $"Related to {card.EffectiveTitle}";
                    }
                    else
                    {
                        foreach (var g in StoreRecommendations.Related(StoreCatalog(), card.Platform, card.EffectiveTitle, genre, Ps5ShelfSize))
                            Ps5Shelf.Add(new ShelfCardVm(g));
                        title = $"More like {card.EffectiveTitle}";
                    }
                }
            }
            else if (Options.ShowRecommended)
            {
                var owned = _libraryGames.Select(g => (g.Platform, g.Title, g.Genre))
                    .Concat(RecentLocalGames.Select(c => (c.Platform, c.EffectiveTitle, "")));
                foreach (var g in StoreRecommendations.ForUser(StoreCatalog(), owned, Ps5ShelfSize))
                    Ps5Shelf.Add(new ShelfCardVm(g));
                title = "Recommended for you";
            }
        }
        catch (Exception ex) { DevLogService.Log($"[Dashboard] PS5 shelf failed: {ex.Message}"); }
        Ps5ShelfTitle = title;
        HasPs5Shelf = Ps5Shelf.Count > 0;
    }

    /// <summary>Raised after the PS5 shelf highlight moves so the view can scroll it into view.</summary>
    public event Action? Ps5ShelfFocusChanged;

    private void ExitPs5Shelf()
    {
        if (_ps5ShelfIndex >= 0 && _ps5ShelfIndex < Ps5Shelf.Count) Ps5Shelf[_ps5ShelfIndex].IsFocused = false;
        _ps5ShelfIndex = -1;
        OnPropertyChanged(nameof(IsPs5ShelfActive));
    }

    /// <summary>Mouse hover over a strip card (-1 = Store, n = All Games): highlights it like the controller does.</summary>
    public void HoverCard(int index)
    {
        if (index == SelectedCardIndex && !IsPs5ShelfActive) return;
        SelectedCardIndex = Math.Clamp(index, -1, Ps5RecentGames.Count);
        UpdateFocusedCard();
    }

    [RelayCommand]
    private void OpenShelfGame(ShelfCardVm? card)
    {
        if (card == null) return;
        if (card.Game != null) OnOpenStoreDetail?.Invoke(card.Game);
        else OnShowRelatedAll?.Invoke(card.SeriesQuery);
    }

    /// <summary>
    /// PS5 shelf navigation. Down from the card strip enters the shelf; Left/Right move along it; Up returns.
    /// Returns true when the key was consumed.
    /// </summary>
    public bool HandlePs5ShelfKey(Avalonia.Input.Key key)
    {
        if (!IsPs5ShelfActive)
        {
            if (key != Avalonia.Input.Key.Down || Ps5Shelf.Count == 0) return false;
            _ps5ShelfIndex = 0;
            Ps5Shelf[0].IsFocused = true;
            OnPropertyChanged(nameof(IsPs5ShelfActive));
            Ps5ShelfFocusChanged?.Invoke();
            return true;
        }

        int prev = _ps5ShelfIndex;
        switch (key)
        {
            case Avalonia.Input.Key.Right: _ps5ShelfIndex = Math.Min(prev + 1, Ps5Shelf.Count - 1); break;
            case Avalonia.Input.Key.Left:  _ps5ShelfIndex = Math.Max(prev - 1, 0); break;
            case Avalonia.Input.Key.Up:    ExitPs5Shelf(); return true;
            case Avalonia.Input.Key.Enter:
            case Avalonia.Input.Key.X:
                OpenShelfGame(Ps5Shelf[prev]);
                return true;
            case Avalonia.Input.Key.Down: return true;
            default: return false;
        }
        Ps5Shelf[prev].IsFocused = false;
        Ps5Shelf[_ps5ShelfIndex].IsFocused = true;
        Ps5ShelfFocusChanged?.Invoke();
        return true;
    }

    /// <summary>Invoked by MainWindow when Play is pressed for the focused card.</summary>
    public Action<LocalGameCardVm>? OnPlayFocusedCard { get; set; }
    /// <summary>Invoked by MainWindow when "..." is pressed for the focused card (open detail page).</summary>
    public Action<LocalGameCardVm>? OnOpenFocusedCardDetail { get; set; }
    public Action<LocalGameCardVm>? OnMenuFocusedCard { get; set; }
    /// <summary>Invoked when the user navigates to the All Games / Library page.</summary>
    public Action? OnNavigateToLibrary { get; set; }
    /// <summary>Invoked when the user navigates to a specific page (e.g. friends/inbox).</summary>
    public Action<string>? OnNavigateToPage { get; set; }
    public Action<string>? OnNavigateToMediaSection { get; set; }
    public Action? OnOpenQuickMenu { get; set; }

    private static readonly string[] Ps6DockItems =
        { "Home", "Library", "Notifications", "Friends", "Music", "Downloads", "Profile", "Settings", "Power" };
    [ObservableProperty] private int _ps6DockIndex = -1;
    public bool IsPs6DockActive => Ps6DockIndex >= 0;
    public string Ps6DockLabel => Ps6DockIndex >= 0 && Ps6DockIndex < Ps6DockItems.Length
        ? Ps6DockItems[Ps6DockIndex]
        : "Home";
    public bool Ps6DockHomeSelected => Ps6DockIndex is -1 or 0;
    public bool Ps6DockLibrarySelected => Ps6DockIndex == 1;
    public bool Ps6DockInboxSelected => Ps6DockIndex == 2;
    public bool Ps6DockFriendsSelected => Ps6DockIndex == 3;
    public bool Ps6DockMusicSelected => Ps6DockIndex == 4;
    public bool Ps6DockDownloadsSelected => Ps6DockIndex == 5;
    public bool Ps6DockProfileSelected => Ps6DockIndex == 6;
    public bool Ps6DockSettingsSelected => Ps6DockIndex == 7;
    public bool Ps6DockPowerSelected => Ps6DockIndex == 8;

    partial void OnPs6DockIndexChanged(int value)
    {
        OnPropertyChanged(nameof(IsPs6DockActive));
        OnPropertyChanged(nameof(Ps6DockLabel));
        OnPropertyChanged(nameof(Ps6DockHomeSelected));
        OnPropertyChanged(nameof(Ps6DockLibrarySelected));
        OnPropertyChanged(nameof(Ps6DockInboxSelected));
        OnPropertyChanged(nameof(Ps6DockFriendsSelected));
        OnPropertyChanged(nameof(Ps6DockMusicSelected));
        OnPropertyChanged(nameof(Ps6DockDownloadsSelected));
        OnPropertyChanged(nameof(Ps6DockProfileSelected));
        OnPropertyChanged(nameof(Ps6DockSettingsSelected));
        OnPropertyChanged(nameof(Ps6DockPowerSelected));
    }

    /// <summary>-1 = none, 0 = search, 1 = settings: the header icons reached with Up from the games row.</summary>
    [ObservableProperty] private int _ps6HeaderIndex = -1;
    public bool IsPs6HeaderActive => Ps6HeaderIndex >= 0;
    public bool Ps6HeaderSearchFocused => Ps6HeaderIndex == 0;
    public bool Ps6HeaderSettingsFocused => Ps6HeaderIndex == 1;

    partial void OnPs6HeaderIndexChanged(int value)
    {
        OnPropertyChanged(nameof(IsPs6HeaderActive));
        OnPropertyChanged(nameof(Ps6HeaderSearchFocused));
        OnPropertyChanged(nameof(Ps6HeaderSettingsFocused));
    }

    /// <summary>Cover of the highlighted game, used as the PS6 dashboard backdrop (empty for Store / Library tiles).</summary>
    public string? Ps6BackdropUrl => Options.ShowCoverBackground ? FocusedCard?.CoverUrl : null;

    /// <summary>PS6 vertical navigation: games row ⇄ dock (Down / Up) and games row ⇄ header (Up / Down).</summary>
    public bool HandlePs6DockKey(Avalonia.Input.Key key)
    {
        if (ShowAchievementList)
        {
            if (key is Avalonia.Input.Key.Escape or Avalonia.Input.Key.Y or Avalonia.Input.Key.Enter or Avalonia.Input.Key.X)
                ShowAchievementList = false;
            return true;
        }
        if (key == Avalonia.Input.Key.Y && !IsPs6DockActive && !IsPs6HeaderActive && Options.ShowAchievements)
        {
            ToggleAchievementList();
            return true;
        }
        if (IsPs5ShelfActive)
        {
            if (key == Avalonia.Input.Key.Down) { ExitPs5Shelf(); Ps6DockIndex = 0; return true; }
            return HandlePs5ShelfKey(key);
        }
        if (!IsPs6DockActive && !IsPs6HeaderActive && key == Avalonia.Input.Key.Down && Ps5Shelf.Count > 0)
            return HandlePs5ShelfKey(key);
        if (IsPs6HeaderActive)
        {
            switch (key)
            {
                case Avalonia.Input.Key.Left: Ps6HeaderIndex = 0; break;
                case Avalonia.Input.Key.Right: Ps6HeaderIndex = 1; break;
                case Avalonia.Input.Key.Down: Ps6HeaderIndex = -1; break;
                case Avalonia.Input.Key.Up: break;
                case Avalonia.Input.Key.Enter:
                case Avalonia.Input.Key.X:
                    if (Ps6HeaderIndex == 0) NavigateToAllGames(); else Ps6OpenSettings();
                    Ps6HeaderIndex = -1;
                    break;
                case Avalonia.Input.Key.Escape: Ps6HeaderIndex = -1; break;
                default: return false;
            }
            return true;
        }

        if (!IsPs6DockActive)
        {
            if (key == Avalonia.Input.Key.Up) { Ps6HeaderIndex = 1; return true; }
            if (key != Avalonia.Input.Key.Down) return false;
            Ps6DockIndex = 0;
            return true;
        }

        switch (key)
        {
            case Avalonia.Input.Key.Left:
                Ps6DockIndex = Math.Max(0, Ps6DockIndex - 1);
                break;
            case Avalonia.Input.Key.Right:
                Ps6DockIndex = Math.Min(Ps6DockItems.Length - 1, Ps6DockIndex + 1);
                break;
            case Avalonia.Input.Key.Up:
                Ps6DockIndex = -1;
                break;
            case Avalonia.Input.Key.Enter:
                ActivatePs6DockItem();
                break;
            case Avalonia.Input.Key.Down:
                break;
            default:
                return false;
        }

        return true;
    }

    [RelayCommand] private void Ps6DockHome() { Ps6DockIndex = -1; }
    [RelayCommand] private void Ps6DockLibrary() { Ps6DockIndex = -1; OnNavigateToLibrary?.Invoke(); }
    [RelayCommand] private void Ps6DockInbox() { Ps6DockIndex = -1; OnNavigateToPage?.Invoke("inbox"); }
    [RelayCommand] private void Ps6DockFriends() { Ps6DockIndex = -1; OnNavigateToPage?.Invoke("friends"); }
    [RelayCommand] private void Ps6DockMusic() { Ps6DockIndex = -1; OnNavigateToMediaSection?.Invoke("music"); }
    [RelayCommand] private void Ps6DockDownloads() { Ps6DockIndex = -1; OnNavigateToPage?.Invoke("downloads"); }
    [RelayCommand] private void Ps6DockProfile() { Ps6DockIndex = -1; OnNavigateToPage?.Invoke("profile"); }
    [RelayCommand] private void Ps6DockSettings() { Ps6DockIndex = -1; OnNavigateToPage?.Invoke("settings"); }
    [RelayCommand] private void Ps6DockPower() { Ps6DockIndex = -1; OnOpenQuickMenu?.Invoke(); }
    [RelayCommand] private void Ps6OpenSettings() => OnNavigateToPage?.Invoke("settings");

    private void ActivatePs6DockItem()
    {
        switch (Ps6DockIndex)
        {
            case 0: Ps6DockHome(); break;
            case 1: Ps6DockLibrary(); break;
            case 2: Ps6DockInbox(); break;
            case 3: Ps6DockFriends(); break;
            case 4: Ps6DockMusic(); break;
            case 5: Ps6DockDownloads(); break;
            case 6: Ps6DockProfile(); break;
            case 7: Ps6DockSettings(); break;
            case 8: Ps6DockPower(); break;
        }
    }

    [ObservableProperty] private bool _isStoreFocused = true;
    [ObservableProperty] private bool _isAllGamesFocused;

    /// <summary>Switch dashboard: highlighted button of the round shortcut bar (-1 = the tile row has focus).</summary>
    [ObservableProperty] private int _switchBarIndex = -1;
    public bool InSwitchBar => SwitchBarIndex >= 0;
    public bool SwitchBar0 => SwitchBarIndex == 0;
    public bool SwitchBar1 => SwitchBarIndex == 1;
    public bool SwitchBar2 => SwitchBarIndex == 2;
    public bool SwitchBar3 => SwitchBarIndex == 3;
    public bool SwitchBar4 => SwitchBarIndex == 4;
    public bool SwitchBar5 => SwitchBarIndex == 5;
    public bool SwitchBar6 => SwitchBarIndex == 6;
    private const int SwitchBarLast = 6;
    partial void OnSwitchBarIndexChanged(int value)
    {
        OnPropertyChanged(nameof(InSwitchBar));
        OnPropertyChanged(nameof(SwitchBar0));
        OnPropertyChanged(nameof(SwitchBar1));
        OnPropertyChanged(nameof(SwitchBar2));
        OnPropertyChanged(nameof(SwitchBar3));
        OnPropertyChanged(nameof(SwitchBar4));
        OnPropertyChanged(nameof(SwitchBar5));
        OnPropertyChanged(nameof(SwitchBar6));
    }

    /// <summary>Handles a D-pad/A press while the Switch shortcut bar is focused or being entered. Returns true when consumed.</summary>
    public bool HandleSwitchBarKey(string key)
    {
        if (key == "Return") key = "Enter"; // Key.Enter.ToString() yields "Return"
        if (!InSwitchBar)
        {
            if (key != "Down") return false;
            SwitchBarIndex = 0;
            return true;
        }
        switch (key)
        {
            case "Left":  SwitchBarIndex = Math.Max(0, SwitchBarIndex - 1); break;
            case "Right": SwitchBarIndex = Math.Min(SwitchBarLast, SwitchBarIndex + 1); break;
            case "Up":    SwitchBarIndex = -1; break;
            case "Enter":
                switch (SwitchBarIndex)
                {
                    case 0: NavigateToAllGames(); break;
                    case 1: OpenFeaturedDetail(); break;
                    case 2: NavigateToAchievements(); break;
                    case 3: OpenMoviesFolder(); break;
                    case 4: NavigateToFriends(); break;
                    case 5: NavigateToInbox(); break;
                    default: NavigateToSettings(); break;
                }
                break;
        }
        return true;
    }

    /// <summary>True when the first (Store) tile is highlighted.</summary>
    public bool IsAtFirstTile => SelectedCardIndex < 0;

    /// <summary>
    /// Moves the highlight across the whole strip: Store (-1), recent games (0..n-1), All Games (n).
    /// </summary>
    public void MoveFocus(int delta)
    {
        int next = Math.Clamp(SelectedCardIndex + delta, -1, Ps5RecentGames.Count);
        SelectedCardIndex = next;
        UpdateFocusedCard();
    }

    /// <summary>Activates the currently highlighted tile (Store, game detail or All Games).</summary>
    public void ActivateFocusedTile()
    {
        if (IsAllGamesFocused) NavigateToAllGames();
        else if (IsStoreFocused) OpenFeaturedDetail();
        else OpenFocusedCardDetail();
    }

    /// <summary>Start button: opens the game's options menu (settings, mods, groups, report…).</summary>
    public void MenuFocusedTile()
    {
        if (IsAllGamesFocused || IsStoreFocused) return;
        if (FocusedCard != null) OnMenuFocusedCard?.Invoke(FocusedCard);
    }

    /// <summary>X button: launches the highlighted game; Store / All Games tiles just open.</summary>
    public void LaunchFocusedTile()
    {
        if (IsAllGamesFocused) NavigateToAllGames();
        else if (IsStoreFocused) OpenFeaturedDetail();
        else PlayFocusedCard();
    }

    // ── Default dashboard focus: hero → Continue Playing cards → Media cards → Recent Achievements ──
    private enum DefaultRow { Hero, Recent, Media, Achievements }
    private static readonly DefaultRow[] DefaultRows = { DefaultRow.Hero, DefaultRow.Recent, DefaultRow.Media, DefaultRow.Achievements };
    private const int DefaultMediaCount = 3;
    private DefaultRow _defaultRow = DefaultRow.Hero;
    private int _defaultCol;
    private bool _defaultFocusSet;
    [ObservableProperty] private bool _isHeroFocused;
    [ObservableProperty] private bool _isDefaultMoviesFocused;
    [ObservableProperty] private bool _isDefaultTvFocused;
    [ObservableProperty] private bool _isDefaultMusicFocused;
    [ObservableProperty] private bool _isDefaultNoAchievementsFocused;

    /// <summary>Raised after the highlight moves so the view can scroll the focused item into view.</summary>
    public event Action? DefaultFocusChanged;

    private int DefaultRowCount(DefaultRow row) => row switch
    {
        DefaultRow.Hero => FeaturedGame != null && Options.ShowFeatured ? 1 : 0,
        DefaultRow.Recent => Options.ShowRecent ? RecentLocalGames.Count : 0,
        DefaultRow.Media => Options.ShowMedia ? DefaultMediaCount : 0,
        // With no achievements the "🏆 Achievements" card is the single focusable item.
        _ => Options.ShowAchievements ? Math.Max(1, RecentAchievements.Count) : 0,
    };

    /// <summary>True when the highlight is at the left edge, where Left opens the navigation menu.</summary>
    public bool IsAtDefaultFirstItem => !_defaultFocusSet || _defaultCol <= 0 || _defaultRow == DefaultRow.Achievements;

    /// <summary>Moves the highlight: dx steps along a row, dy jumps between rows (Achievements is a vertical list).</summary>
    public void MoveDefaultFocus(int dx, int dy)
    {
        if (!_defaultFocusSet) { ResetDefaultFocus(); return; }
        int idx = Array.IndexOf(DefaultRows, _defaultRow);
        if (dx != 0 && _defaultRow != DefaultRow.Achievements)
        {
            SetDefaultFocus(_defaultRow, Math.Clamp(_defaultCol + dx, 0, Math.Max(0, DefaultRowCount(_defaultRow) - 1)));
            return;
        }
        if (dy == 0) return;
        if (_defaultRow == DefaultRow.Achievements)
        {
            int next = _defaultCol + dy;
            if (next >= 0 && next < DefaultRowCount(DefaultRow.Achievements)) { SetDefaultFocus(_defaultRow, next); return; }
        }
        for (int i = idx + dy; i >= 0 && i < DefaultRows.Length; i += dy)
        {
            int count = DefaultRowCount(DefaultRows[i]);
            if (count == 0) continue;
            int col = DefaultRows[i] == DefaultRow.Achievements ? 0 : Math.Min(_defaultCol, count - 1);
            if (dy < 0 && DefaultRows[i] == DefaultRow.Achievements) col = count - 1;
            SetDefaultFocus(DefaultRows[i], col);
            return;
        }
    }

    /// <summary>Highlights the first available item so the dashboard never shows without a visible selection.</summary>
    public void ResetDefaultFocus()
    {
        foreach (var row in DefaultRows)
            if (DefaultRowCount(row) > 0) { SetDefaultFocus(row, 0); return; }
        _defaultFocusSet = false;
        ClearDefaultFocusFlags();
    }

    private void ClearDefaultFocusFlags()
    {
        foreach (var c in RecentLocalGames) c.IsFocused = false;
        foreach (var a in RecentAchievements) a.IsCardFocused = false;
        IsHeroFocused = IsDefaultMoviesFocused = IsDefaultTvFocused = IsDefaultMusicFocused = IsDefaultNoAchievementsFocused = false;
    }

    private void SetDefaultFocus(DefaultRow row, int col)
    {
        _defaultFocusSet = true;
        _defaultRow = row;
        _defaultCol = col;
        ClearDefaultFocusFlags();
        switch (row)
        {
            case DefaultRow.Hero: IsHeroFocused = true; break;
            case DefaultRow.Recent: if (col < RecentLocalGames.Count) RecentLocalGames[col].IsFocused = true; break;
            case DefaultRow.Media:
                IsDefaultMoviesFocused = col == 0; IsDefaultTvFocused = col == 1; IsDefaultMusicFocused = col == 2; break;
            case DefaultRow.Achievements:
                if (RecentAchievements.Count == 0) IsDefaultNoAchievementsFocused = true;
                else if (col < RecentAchievements.Count) RecentAchievements[col].IsCardFocused = true;
                break;
        }
        OnPropertyChanged(nameof(IsAtDefaultFirstItem));
        DefaultFocusChanged?.Invoke();
    }

    /// <summary>A button: opens the highlighted hero / card / media section / achievements page.</summary>
    public void OpenDefaultFocused()
    {
        if (!_defaultFocusSet) ResetDefaultFocus();
        switch (_defaultRow)
        {
            case DefaultRow.Hero: OpenFeaturedDetail(); break;
            case DefaultRow.Recent:
                if (_defaultCol < RecentLocalGames.Count) OnOpenFocusedCardDetail?.Invoke(RecentLocalGames[_defaultCol]);
                break;
            case DefaultRow.Media:
                OnNavigateToMediaSection?.Invoke(_defaultCol switch { 0 => "movies", 1 => "tvshows", _ => "music" });
                break;
            case DefaultRow.Achievements: NavigateToAchievements(); break;
        }
    }

    /// <summary>X button: launches the highlighted hero / card; other rows just open.</summary>
    public void PlayDefaultFocused()
    {
        if (!_defaultFocusSet) ResetDefaultFocus();
        if (_defaultRow == DefaultRow.Hero) ContinuePlaying();
        else if (_defaultRow == DefaultRow.Recent && _defaultCol < RecentLocalGames.Count)
            OnPlayFocusedCard?.Invoke(RecentLocalGames[_defaultCol]);
        else OpenDefaultFocused();
    }

    private void UpdateFocusedCard()
    {
        UpdateFocusedCardCore();
        RefreshFocusedCardExtras(FocusedCard);
        RefreshPs5Shelf();
        OnPropertyChanged(nameof(Ps6BackdropUrl));
    }

    private void UpdateFocusedCardCore()
    {
        // Clear old focus
        foreach (var c in Ps5RecentGames)
            c.IsFocused = false;

        NotifySwitchShown();
        IsStoreFocused    = SelectedCardIndex < 0;
        IsAllGamesFocused = SelectedCardIndex >= Ps5RecentGames.Count;

        if (SelectedCardIndex < 0 || SelectedCardIndex >= Ps5RecentGames.Count)
        {
            FocusedCard     = null;
            FocusedCardTitle    = "";
            FocusedCardPlatform = "";
            FocusedCardPlaytime = "";
            HasFocusedCard  = false;
            FocusedCardAchievements.Clear();
            if (SelectedCardIndex >= Ps5RecentGames.Count)
                foreach (var a in RecentAchievements.Take(5)) FocusedCardAchievements.Add(a);
            FocusedCardTrophyHeader = SelectedCardIndex < 0 ? "" : $"Recent {Options.AchievementsWordLower}";
            OnPropertyChanged(nameof(HasFocusedCardAchievements));
            NotifySwitchShown();
            return;
        }

        var card = Ps5RecentGames[SelectedCardIndex];
        card.IsFocused      = true;
        FocusedCard         = card;
        FocusedCardTitle    = card.EffectiveTitle;
        FocusedCardPlatform = card.Platform;
        FocusedCardPlaytime = card.PlaytimeLabel;
        HasFocusedCard      = true;
        NotifySwitchShown();

        FocusedCardAchievements.Clear();
        var related = RecentAchievements
            .Where(a => string.Equals(a.GameTitle, card.EffectiveTitle, StringComparison.OrdinalIgnoreCase))
            .ToList();
        foreach (var a in related.Take(6))
            FocusedCardAchievements.Add(a);
        FocusedCardTrophyHeader = $"{card.EffectiveTitle} · {Options.AchievementsWord}";
        OnPropertyChanged(nameof(HasFocusedCardAchievements));
    }

    [RelayCommand]
    private void PlayFocusedCard()
    {
        if (FocusedCard != null)
            OnPlayFocusedCard?.Invoke(FocusedCard);
        else if (_heroLocalCard != null)
            OnContinuePlaying?.Invoke(_heroLocalCard);
    }

    [RelayCommand]
    private void OpenFocusedCardDetail()
    {
        if (FocusedCard != null)
            OnOpenFocusedCardDetail?.Invoke(FocusedCard);
        else
            OpenFeaturedDetail();
    }

    [RelayCommand]
    private void NavigateToAllGames() => OnNavigateToLibrary?.Invoke();

    [RelayCommand]
    private void NavigateToFriends() => OnNavigateToPage?.Invoke("friends");

    [RelayCommand]
    private void NavigateToInbox() => OnNavigateToPage?.Invoke("inbox");

    [RelayCommand]
    private void NavigateToSettings() => OnNavigateToPage?.Invoke("settings");

    /// <summary>Opens the page that lists the user's achievements (their profile).</summary>
    [RelayCommand]
    private void NavigateToAchievements() => OnNavigateToPage?.Invoke("profile");

    /// <summary>Per-design customisation (assets, accent, size, position) of the active dashboard.</summary>
    public DashboardOptionsVm Options { get; } = new();

    /// <summary>Switch game info panel: launches the game shown there.</summary>
    [RelayCommand]
    private void PlaySwitchShown()
    {
        if (SwitchShownCard is { } card) OnPlayFocusedCard?.Invoke(card);
    }

    private LocalGameCardVm? _switchHoverCard;
    /// <summary>Game under the mouse on the Switch dashboard (null when none).</summary>
    public LocalGameCardVm? SwitchHoverCard
    {
        get => _switchHoverCard;
        set { if (SetProperty(ref _switchHoverCard, value)) NotifySwitchShown(); }
    }
    public LocalGameCardVm? SwitchShownCard => _switchHoverCard ?? FocusedCard;
    public bool HasSwitchShownCard => SwitchShownCard != null;
    public string SwitchShownTitle => SwitchShownCard?.EffectiveTitle ?? "";
    public string SwitchShownPlatform => SwitchShownCard?.Platform ?? "";
    public string SwitchShownKind => SwitchShownCard?.KindLabel ?? "";
    public string SwitchShownPlaytime
    {
        get
        {
            if (SwitchShownCard is not { } c) return "";
            int minutes = PlaytimeService.GetTotalMinutes(c.Platform, c.EffectiveTitle);
            return minutes <= 0 ? "No play time yet"
                 : minutes < 60 ? $"{minutes}m played"
                 : $"{minutes / 60}h {minutes % 60}m played";
        }
    }
    private void NotifySwitchShown()
    {
        OnPropertyChanged(nameof(SwitchShownCard));
        OnPropertyChanged(nameof(HasSwitchShownCard));
        OnPropertyChanged(nameof(SwitchShownTitle));
        OnPropertyChanged(nameof(SwitchShownPlatform));
        OnPropertyChanged(nameof(SwitchShownPlaytime));
        OnPropertyChanged(nameof(SwitchShownKind));
    }

    // ── Media blade commands ────────────────────────────────────────────────────
    [RelayCommand]
    private void OpenMoviesFolder() => OnNavigateToMediaSection?.Invoke("movies");

    [RelayCommand]
    private void OpenMusicFolder() => OnNavigateToMediaSection?.Invoke("music");

    [RelayCommand]
    private void OpenTvShowsFolder() => OnNavigateToMediaSection?.Invoke("tvshows");

    // ── Dashboard friend actions ───────────────────────────────────────────────
    private const string InvitePayloadSeparator = "|";
    [ObservableProperty] private string _dashboardInviteStatus = "";

    /// <summary>Invoked when the user sends a game invite from the Dashboard Friends section.</summary>
    public Func<string, string, string, string, System.Threading.Tasks.Task<bool>>? OnInviteFriend { get; set; }
    /// <summary>Invoked when the user clicks "View" on a friend in the Dashboard.</summary>
    public Action<string>? OnViewFriendProfile { get; set; }
    /// <summary>Invoked when the user clicks "Message" on a friend in the Dashboard.</summary>
    public Action<string>? OnMessageFriend { get; set; }
    /// <summary>Holds context about the currently running game so the invite can be populated.</summary>
    public Func<(string? title, string? platform)>? OnResolveCurrentGameContext { get; set; }

    [RelayCommand]
    private async System.Threading.Tasks.Task InviteFriendViaConnection(string? payload)
    {
        if (string.IsNullOrWhiteSpace(payload)) return;
        string[] parts = payload.Split(InvitePayloadSeparator, 2, StringSplitOptions.TrimEntries);
        if (parts.Length < 2) return;
        string friendUsername  = parts[0];
        string connectionType  = parts[1];

        var (gameName, platform) = OnResolveCurrentGameContext?.Invoke() ?? (null, null);
        if (string.IsNullOrEmpty(gameName))
        {
            DashboardInviteStatus = "Start a game first, then send an invite.";
            return;
        }
        if (OnInviteFriend == null)
        {
            DashboardInviteStatus = "Invite service is unavailable right now.";
            return;
        }
        DashboardInviteStatus = "";
        try
        {
            bool sent = await OnInviteFriend(friendUsername, gameName, platform ?? "", connectionType);
            DashboardInviteStatus = sent
                ? $"Invite sent to {friendUsername} ({connectionType})"
                : "Invite was not sent.";
        }
        catch (Exception ex)
        {
            DashboardInviteStatus = $"Invite failed: {ex.Message}";
        }
    }

    [RelayCommand]
    private void ViewFriend(string? friendUsername)
    {
        if (string.IsNullOrWhiteSpace(friendUsername)) return;
        OnViewFriendProfile?.Invoke(friendUsername);
    }

    [RelayCommand]
    private void MessageFriend(string? friendUsername)
    {
        if (string.IsNullOrWhiteSpace(friendUsername)) return;
        OnMessageFriend?.Invoke(friendUsername);
    }

    // ── XB360 blade navigation ────────────────────────────────────────────────
    private static readonly string[] Xb360Blades = { "mygames", "social", "games", "media", "settings" };

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsXb360MyGamesBlade))]
    [NotifyPropertyChangedFor(nameof(IsXb360SocialBlade))]
    [NotifyPropertyChangedFor(nameof(IsXb360GamesBlade))]
    [NotifyPropertyChangedFor(nameof(IsXb360MediaBlade))]
    [NotifyPropertyChangedFor(nameof(IsXb360SettingsBlade))]
    private int _xb360BladeIndex;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsXb360MyGamesBlade))]
    [NotifyPropertyChangedFor(nameof(IsXb360SocialBlade))]
    [NotifyPropertyChangedFor(nameof(IsXb360GamesBlade))]
    [NotifyPropertyChangedFor(nameof(IsXb360MediaBlade))]
    [NotifyPropertyChangedFor(nameof(IsXb360SettingsBlade))]
    private string _xb360ActiveBlade = "mygames";

    [ObservableProperty] private int _xb360GameFocusIndex;
    [ObservableProperty] private LocalGameCardVm? _xb360FocusedGame;
    [ObservableProperty] private bool _xb360HasFocusedGame;

    public bool IsXb360MyGamesBlade  => Xb360ActiveBlade == "mygames";
    public bool IsXb360SocialBlade   => Xb360ActiveBlade == "social";
    public bool IsXb360GamesBlade    => Xb360ActiveBlade == "games";
    public bool IsXb360MediaBlade    => Xb360ActiveBlade == "media";
    public bool IsXb360SettingsBlade => Xb360ActiveBlade == "settings";

    partial void OnXb360BladeIndexChanged(int value)
    {
        int idx = Math.Clamp(value, 0, Xb360Blades.Length - 1);
        Xb360ActiveBlade = Xb360Blades[idx];
    }

    public void MoveXb360Blade(int delta)
    {
        int next = Math.Clamp(Xb360BladeIndex + delta, 0, Xb360Blades.Length - 1);
        Xb360BladeIndex = next;
    }

    public void MoveXb360GameFocus(int delta)
    {
        if (LocalLibraryGames.Count == 0) return;
        int next = Math.Clamp(Xb360GameFocusIndex + delta, 0, LocalLibraryGames.Count - 1);
        Xb360GameFocusIndex = next;
        foreach (var c in LocalLibraryGames) c.IsFocused = false;
        Xb360FocusedGame = LocalLibraryGames[next];
        Xb360HasFocusedGame = true;
        Xb360FocusedGame.IsFocused = true;
    }

    /// <summary>A button on the classic XB360 dash: opens the focused game's info, or runs the active blade's main function.</summary>
    public void ActivateXb360()
    {
        switch (Xb360ActiveBlade)
        {
            case "social": OnNavigateToPage?.Invoke("friends"); return;
            case "media": OnNavigateToMediaSection?.Invoke("movies"); return;
            case "settings": OnNavigateToPage?.Invoke("settings"); return;
            case "games":
                if (Xb360FocusedGame != null) OnOpenLocalDetail?.Invoke(Xb360FocusedGame);
                else OnNavigateToLibrary?.Invoke();
                return;
            default:
                if (Xb360FocusedGame != null) OnOpenLocalDetail?.Invoke(Xb360FocusedGame);
                else OnNavigateToLibrary?.Invoke();
                return;
        }
    }

    [RelayCommand]
    private void PlayXb360FocusedGame()
    {
        if (Xb360FocusedGame != null) OnContinuePlaying?.Invoke(Xb360FocusedGame);
    }

    [RelayCommand]
    private void OpenXb360FocusedGameDetail()
    {
        if (Xb360FocusedGame != null) OnOpenLocalDetail?.Invoke(Xb360FocusedGame);
    }
}

public partial class SteamDashboardNewsTileVm : ObservableObject
{
    public string Category { get; init; } = "";
    public string Title { get; init; } = "";
    public string Subtitle { get; init; } = "";
    public string Meta { get; init; } = "";
    public string? CoverUrl { get; init; }
    public string CoverGradient { get; init; } = "#0d2137,#163d5e";
    /// <summary>What activating the tile does: "profile", "friends", "inbox", "media", "library", "store" or "" (nothing).</summary>
    public string Action { get; init; } = "";
    /// <summary>Store game opened by an Action of "store".</summary>
    public StoreGame? Store { get; init; }
    [ObservableProperty] private bool _isFocused;
}
