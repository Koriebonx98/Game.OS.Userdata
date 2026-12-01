using System;
using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.Linq;
using System.Threading.Tasks;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using GameLauncher.Models;

namespace GameLauncher.ViewModels;

/// <summary>
/// PS5-style quick menu view model. Provides module pages and actions:
/// Home / Switcher / Recent / Notifications / Downloads / Friends / Inbox / Achievements / Media / Browser / Power.
/// </summary>
public partial class QuickMenuViewModel : ViewModelBase
{
    private readonly DispatcherTimer _xb360ClockTimer;
    private const int MaxRecentGames = 5;
    private static readonly string[] HubOrder =
    {
        "home", "switcher", "recent", "notifications", "downloads",
        "friends", "inbox", "achievements", "guides", "media", "browser", "power"
    };
    private static readonly string[] Ps6HubOrder =
    {
        "home", "switcher", "notifications", "friends", "media", "recent",
        "downloads", "guides", "achievements", "inbox", "settings", "power"
    };
    private static readonly string[] XbOneHubOrder =
        { "achievements", "friends", "inbox", "home", "switcher", "downloads" };
    // XB360 two-axis navigation arrays
    // Up/Down navigates the center list; Left/Right navigates between blade tabs.
    private static readonly string[] Xb360CenterItemKeys =
        { "home", "friends", "achievements", "inbox", "notifications", "recent", "downloads", "tools", "exit" };

    private static readonly string[] Xb360BladeOrder =
        { "games", "profile", "main", "media", "settings" };

    // ── Friend context menu options ────────────────────────────────────────
    private static readonly string[] Xb360FriendContextOptions =
        { "view", "invite", "message" };

    // ── Current game/session ────────────────────────────────────────────────
    [ObservableProperty] private string _currentGameTitle = "";
    [ObservableProperty] private string _currentSessionLabel = "Not playing";
    [ObservableProperty] private bool _isPlayingGame;
    [ObservableProperty] private string _currentUsername = "";
    [ObservableProperty] private string _xb360CurrentTimeLabel = "";

    // ── Header text (center panel text from PS5 ref) ───────────────────────
    [ObservableProperty] private string _menuTitle = "Home";
    [ObservableProperty] private string _menuSubtitle = "Return to the home screen.";

    // ── Visual style selection ───────────────────────────────────────────────
    [ObservableProperty] private string _quickMenuTheme = "PS5";
    public bool IsPs5Theme => string.Equals(QuickMenuTheme, "PS5", StringComparison.OrdinalIgnoreCase);
    public bool IsPs6Theme => string.Equals(QuickMenuTheme, "PS6", StringComparison.OrdinalIgnoreCase);
    public bool IsXb360Theme => string.Equals(QuickMenuTheme, "XB360", StringComparison.OrdinalIgnoreCase);
    public bool IsGameOsTheme => string.Equals(QuickMenuTheme, "GameOS", StringComparison.OrdinalIgnoreCase);
    public bool IsWiiTheme => string.Equals(QuickMenuTheme, "Wii", StringComparison.OrdinalIgnoreCase);
    public bool IsSwitchTheme => string.Equals(QuickMenuTheme, "Switch", StringComparison.OrdinalIgnoreCase);
    public bool IsSteamBpmTheme => string.Equals(QuickMenuTheme, "SteamBPM", StringComparison.OrdinalIgnoreCase);
    public bool IsXbOneTheme => string.Equals(QuickMenuTheme, "XBOne", StringComparison.OrdinalIgnoreCase);
    public bool UsesHubLayout => !IsGameOsTheme && !IsWiiTheme && !IsXb360Theme && !IsSwitchTheme && !IsSteamBpmTheme && !IsXbOneTheme && !IsPs6Theme;
    public bool UsesXb360GuideLayout => IsXb360Theme;

    // ── Hub page state ──────────────────────────────────────────────────────
    [ObservableProperty] private string _activePage = "home";
    [ObservableProperty] private int _selectedHubIndex;

    public bool IsHomePage          => ActivePage == "home";
    public bool IsSwitcherPage      => ActivePage == "switcher";
    public bool IsRecentGamesPage   => ActivePage == "recent";
    public bool IsNotificationsPage => ActivePage == "notifications";
    public bool IsDownloadsPage     => ActivePage == "downloads";
    public bool IsFriendsPage       => ActivePage == "friends";
    public bool IsInboxPage         => ActivePage == "inbox";
    public bool IsMediaPage         => ActivePage == "media";
    public bool IsSettingsPage      => ActivePage == "settings";
    public bool IsBrowserPage       => ActivePage == "browser";
    public bool IsGuidesPage        => ActivePage == "guides";
    public bool IsPowerPage         => ActivePage == "power";
    public bool IsAchievementsPage  => ActivePage == "achievements";

    // ── XB360 two-axis navigation state ────────────────────────────────────
    // Xb360CenterIndex  = Up/Down cursor within the center item list (0–7).
    // Xb360BladeId      = Left/Right blade tab: "games"|"profile"|"main"|"media"|"settings".
    [ObservableProperty] private int _xb360CenterIndex;
    [ObservableProperty] private string _xb360BladeId = "main";

    // ── XB360 Friends sub-navigation ───────────────────────────────────────
    // Xb360FriendsSubMode  = whether keyboard focus is on the right-side friend list.
    // Xb360SelectedFriendIndex = which friend row is highlighted.
    // Xb360FriendContextMenuOpen = whether the per-friend action panel is showing.
    // Xb360FriendContextIndex = which action is highlighted (0=View,1=Invite,2=Message).
    [ObservableProperty] private bool _xb360FriendsSubMode;
    [ObservableProperty] private int  _xb360SelectedFriendIndex;
    [ObservableProperty] private bool _xb360FriendContextMenuOpen;
    [ObservableProperty] private int  _xb360FriendContextIndex;

    // Cursor booleans — used by XAML to highlight the Up/Down position.
    public bool Xb360CursorHome          => IsXb360Theme && Xb360BladeId == "main" && Xb360CenterIndex == 0;
    public bool Xb360CursorFriends       => IsXb360Theme && Xb360BladeId == "main" && Xb360CenterIndex == 1;
    public bool Xb360CursorAchievements  => IsXb360Theme && Xb360BladeId == "main" && Xb360CenterIndex == 2;
    public bool Xb360CursorInbox         => IsXb360Theme && Xb360BladeId == "main" && Xb360CenterIndex == 3;
    public bool Xb360CursorNotifications => IsXb360Theme && Xb360BladeId == "main" && Xb360CenterIndex == 4;
    public bool Xb360CursorRecent        => IsXb360Theme && Xb360BladeId == "main" && Xb360CenterIndex == 5;
    public bool Xb360CursorDownloads     => IsXb360Theme && Xb360BladeId == "main" && Xb360CenterIndex == 6;
    public bool Xb360CursorExit          => IsXb360Theme && Xb360BladeId == "main" && Xb360CenterIndex == 8;
    public bool Xb360CursorTools         => IsXb360Theme && Xb360BladeId == "main" && Xb360CenterIndex == 7;
    /// <summary>XB360: inside the Tools list (Up/Down move through the shared actions, B returns).</summary>
    [ObservableProperty] private bool _xb360ToolsSubMode;

    // Friend context action booleans — which row is highlighted in the action panel.
    public bool Xb360FriendContextView    => Xb360FriendContextMenuOpen && Xb360FriendContextIndex == 0;
    public bool Xb360FriendContextInvite  => Xb360FriendContextMenuOpen && Xb360FriendContextIndex == 1;
    public bool Xb360FriendContextMessage => Xb360FriendContextMenuOpen && Xb360FriendContextIndex == 2;

    /// <summary>Username of the friend currently highlighted in the friends sub-panel.</summary>
    public string Xb360HighlightedFriendUsername =>
        (Xb360SelectedFriendIndex >= 0 && Xb360SelectedFriendIndex < Friends.Count)
            ? Friends[Xb360SelectedFriendIndex].Username
            : "";

    // Blade-active booleans — used by XAML to highlight the Left/Right blade tab.
    public bool Xb360GamesBladeActive    => IsXb360Theme && Xb360BladeId == "games";
    public bool Xb360ProfileBladeActive  => IsXb360Theme && Xb360BladeId == "profile";
    public bool Xb360MainBladeActive     => IsXb360Theme && Xb360BladeId == "main";
    public bool Xb360MediaBladeActive    => IsXb360Theme && Xb360BladeId == "media";
    public bool Xb360SettingsBladeActive => IsXb360Theme && Xb360BladeId == "settings";

    // ── Friends / Inbox ─────────────────────────────────────────────────────
    public ObservableCollection<FriendPresenceVm> OnlineFriends { get; } = new();
    public ObservableCollection<FriendPresenceVm> Friends { get; } = new();
    public System.Collections.Generic.IReadOnlyList<FriendPresenceVm> QuickFriends
        => Friends.Take(6).ToList();
    [ObservableProperty] private bool _hasOnlineFriends;
    [ObservableProperty] private bool _hasFriends;
    [ObservableProperty] private int _unreadMessageCount;
    [ObservableProperty] private string _lastMessagePreview = "";
    [ObservableProperty] private bool _hasUnreadMessages;
    [ObservableProperty] private string _currentGamePlatform = "";
    [ObservableProperty] private string _inviteStatusMessage = "";

    // ── Recent games / switcher / downloads ────────────────────────────────
    public ObservableCollection<LocalGameCardVm> RecentGames { get; } = new();
    public ObservableCollection<QuickMenuSwitcherItemVm> SwitcherItems { get; } = new();
    [ObservableProperty] private int _pendingDownloadCount;
    public bool HasRecentGames => RecentGames.Count > 0;
    public bool HasSwitcherItems => SwitcherItems.Count > 0;
    public bool HasPendingDownloads => PendingDownloadCount > 0;
    public int Xb360RecentGamesCount => RecentGames.Count;
    public int Xb360OnlineFriendsCount => OnlineFriends.Count;
    public int Xb360FriendsCount => Friends.Count;
    public int Xb360MessagesCount => UnreadMessageCount;
    public int Xb360DownloadsCount => PendingDownloadCount;
    public string Xb360UserInitial
    {
        get
        {
            var trimmed = (CurrentUsername ?? "").Trim();
            return trimmed.Length == 0 ? "?" : trimmed[0].ToString().ToUpperInvariant();
        }
    }

    // ── Achievements ────────────────────────────────────────────────────────
    [ObservableProperty] private int _achievementsUnlocked;
    [ObservableProperty] private int _achievementsTotal;
    [ObservableProperty] private string _achievementsLabel = "";
    [ObservableProperty] private bool _hasAchievementsProgress;
    public ObservableCollection<QuickMenuAchievementVm> Achievements { get; } = new();
    [ObservableProperty] private bool _hasAchievements;

    // ── Media ───────────────────────────────────────────────────────────────
    [ObservableProperty] private string _mediaStatusLabel = "Media controls are ready.";
    [ObservableProperty] private string _mediaVolumeLabel = "🔊 80%";
    public Action<int>? OnMediaVolumeStep { get; set; }
    public Func<int>? MediaVolumeProvider { get; set; }

    private void RefreshMediaVolume()
    {
        if (MediaVolumeProvider?.Invoke() is not { } v) return;
        MediaVolumeLabel = (v == 0 ? "🔇 " : "🔊 ") + v + "%";
    }

    [RelayCommand]
    private void MediaVolumeUp() { OnMediaVolumeStep?.Invoke(10); RefreshMediaVolume(); }

    [RelayCommand]
    private void MediaVolumeDown() { OnMediaVolumeStep?.Invoke(-10); RefreshMediaVolume(); }

    // ── Friend chat mini-window ────────────────────────────────────────────
    [ObservableProperty] private bool _showChatWindow;
    [ObservableProperty] private string _chatFriendUsername = "";
    [ObservableProperty] private string _chatError = "";
    [ObservableProperty] private string _newChatMessage = "";
    [ObservableProperty] private bool _isChatBusy;
    public ObservableCollection<Message> ChatMessages { get; } = new();

    // ── Callbacks wired by MainViewModel ────────────────────────────────────
    public Action? OnExitGame { get; set; }
    public Action? OnDismiss { get; set; }
    public Action<string>? OnViewFriendProfile { get; set; }
    public Func<string, Task<System.Collections.Generic.IReadOnlyList<Message>>>? OnLoadConversation { get; set; }
    public Func<string, string, Task<bool>>? OnSendMessage { get; set; }
    public Func<string, string, string, string, Task<bool>>? OnInviteFriend { get; set; }
    public Func<string, Task<bool>>? OnSendFriendRequest { get; set; }
    public Action<string>? OnNavigatePage { get; set; }
    public Action<LocalGameCardVm>? OnLaunchRecentGame { get; set; }
    public Action? OnOpenBrowser { get; set; }
    /// <summary>Opens the browser for (platform, game) on a saved link.</summary>
    public Action<string, string, string>? OnOpenUrl { get; set; }
    public Action? OnSignOut { get; set; }
    public Action? OnSwitchAccount { get; set; }
    public Action? OnExitApplication { get; set; }
    public Action? OnRequestLauncherForeground { get; set; }
    public Action? OnMediaPrevious { get; set; }
    public Action? OnMediaPlayPause { get; set; }
    public Action? OnMediaNext { get; set; }
    public Action? OnMediaSeekBack { get; set; }
    public Action? OnMediaSeekForward { get; set; }
    public Action? OnMediaFullScreen { get; set; }
    public Action? OnMediaTogglePip { get; set; }
    public Action? OnMediaToggleWindowFullscreen { get; set; }
    public Action? OnMediaClosePlayer { get; set; }
    public Func<bool>? IsVideoPlayerOpen { get; set; }
    public Action? OnOpenMusicPage { get; set; }
    /// <summary>Now-playing text for the Media hub (null when nothing is playing in the launcher).</summary>
    public Func<string?>? MediaStatusProvider { get; set; }

    public QuickMenuViewModel()
    {
        _xb360ClockTimer = new DispatcherTimer
        {
            Interval = TimeSpan.FromSeconds(30)
        };
        _xb360ClockTimer.Tick += (_, _) =>
        {
            if (IsXb360Theme)
                Xb360CurrentTimeLabel = DateTime.Now.ToString("h:mm tt");
        };
        _xb360ClockTimer.Start();

        RecentGames.CollectionChanged += OnCollectionsChanged;
        SwitcherItems.CollectionChanged += OnCollectionsChanged;
        OnlineFriends.CollectionChanged += OnCollectionsChanged;
        Friends.CollectionChanged += OnCollectionsChanged;
    }

    private void OnCollectionsChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        OnPropertyChanged(nameof(HasRecentGames));
        OnPropertyChanged(nameof(HasSwitcherItems));
        OnPropertyChanged(nameof(Xb360RecentGamesCount));
        OnPropertyChanged(nameof(Xb360OnlineFriendsCount));
        OnPropertyChanged(nameof(Xb360FriendsCount));
        OnPropertyChanged(nameof(QuickFriends));
        RebuildHubActions();
    }

    /// <summary>Live summary of the built-in downloader for the Downloads page of the quick menu.</summary>
    public string DownloadsSummary
    {
        get
        {
            var items = Services.DownloadManagerService.Instance.Items;
            int active = items.Count(i => i.State == Models.DownloadState.Downloading);
            int queued = items.Count(i => i.State == Models.DownloadState.Queued);
            int paused = items.Count(i => i.State is Models.DownloadState.Paused or Models.DownloadState.Failed);
            return items.Count == 0 ? "No downloads yet." : $"{active} downloading · {queued} queued · {paused} paused/failed";
        }
    }

    public void RefreshDownloadsSummary() => OnPropertyChanged(nameof(DownloadsSummary));

    partial void OnPendingDownloadCountChanged(int value)
    {
        OnPropertyChanged(nameof(HasPendingDownloads));
        OnPropertyChanged(nameof(Xb360DownloadsCount));
    }

    partial void OnCurrentUsernameChanged(string value) => OnPropertyChanged(nameof(Xb360UserInitial));
    partial void OnUnreadMessageCountChanged(int value) => OnPropertyChanged(nameof(Xb360MessagesCount));
    partial void OnQuickMenuThemeChanged(string value)
    {
        OnPropertyChanged(nameof(IsPs5Theme));
        OnPropertyChanged(nameof(IsPs6Theme));
        OnPropertyChanged(nameof(UsesPs6GuideLayout));
        OnPropertyChanged(nameof(IsXb360Theme));
        OnPropertyChanged(nameof(IsGameOsTheme));
        OnPropertyChanged(nameof(IsWiiTheme));
        OnPropertyChanged(nameof(IsSwitchTheme));
        OnPropertyChanged(nameof(IsSteamBpmTheme));
        OnPropertyChanged(nameof(IsXbOneTheme));
        OnPropertyChanged(nameof(UsesXbOneGuideLayout));
        OnPropertyChanged(nameof(UsesHubLayout));
        OnPropertyChanged(nameof(UsesXb360GuideLayout));
        OnPropertyChanged(nameof(UsesSwitchGuideLayout));
        OnPropertyChanged(nameof(UsesSteamGuideLayout));
        RebuildHubActions();
        NotifyXb360BladeProps();
        NotifyXb360CursorProps();
    }

    partial void OnXb360CenterIndexChanged(int value) => NotifyXb360CursorProps();
    partial void OnXb360BladeIdChanged(string value)
    {
        NotifyXb360BladeProps();
        NotifyXb360CursorProps();
    }

    private void NotifyXb360CursorProps()
    {
        OnPropertyChanged(nameof(Xb360CursorHome));
        OnPropertyChanged(nameof(Xb360CursorFriends));
        OnPropertyChanged(nameof(Xb360CursorAchievements));
        OnPropertyChanged(nameof(Xb360CursorInbox));
        OnPropertyChanged(nameof(Xb360CursorNotifications));
        OnPropertyChanged(nameof(Xb360CursorRecent));
        OnPropertyChanged(nameof(Xb360CursorDownloads));
        OnPropertyChanged(nameof(Xb360CursorExit));
        OnPropertyChanged(nameof(Xb360CursorTools));
    }

    private void NotifyXb360BladeProps()
    {
        OnPropertyChanged(nameof(Xb360GamesBladeActive));
        OnPropertyChanged(nameof(Xb360ProfileBladeActive));
        OnPropertyChanged(nameof(Xb360MainBladeActive));
        OnPropertyChanged(nameof(Xb360MediaBladeActive));
        OnPropertyChanged(nameof(Xb360SettingsBladeActive));
    }

    partial void OnActivePageChanged(string value)
    {
        OnPropertyChanged(nameof(IsHomePage));
        OnPropertyChanged(nameof(IsSwitcherPage));
        OnPropertyChanged(nameof(IsRecentGamesPage));
        OnPropertyChanged(nameof(IsNotificationsPage));
        OnPropertyChanged(nameof(IsDownloadsPage));
        OnPropertyChanged(nameof(IsFriendsPage));
        OnPropertyChanged(nameof(IsInboxPage));
        OnPropertyChanged(nameof(IsMediaPage));
        OnPropertyChanged(nameof(ShowMediaBar));
        OnPropertyChanged(nameof(IsSettingsPage));
        OnPropertyChanged(nameof(IsBrowserPage));
        OnPropertyChanged(nameof(IsGuidesPage));
        OnPropertyChanged(nameof(IsPowerPage));
        OnPropertyChanged(nameof(IsAchievementsPage));
        UpdateMenuHeader(value);
        Ps6ListFocused = false;
        Xb360ToolsSubMode = false;
        RebuildHubActions();

        // XB360 uses Xb360CenterIndex/BladeId for navigation — do not sync ActivePage ↔ SelectedHubIndex.
        if (IsXb360Theme) return;

        var navigationOrder = GetCurrentNavigationOrder();
        int idx = Array.IndexOf(navigationOrder, value);
        if (idx >= 0 && idx != SelectedHubIndex)
            SelectedHubIndex = idx;
    }

    partial void OnSelectedHubIndexChanged(int value)
    {
        // XB360 uses Xb360CenterIndex/BladeId — SelectedHubIndex is not relevant there.
        if (IsXb360Theme) return;

        var navigationOrder = GetCurrentNavigationOrder();
        if (navigationOrder.Length == 0) return;

        int idx = Math.Clamp(value, 0, navigationOrder.Length - 1);
        if (idx != value)
        {
            SelectedHubIndex = idx;
            return;
        }

        var page = navigationOrder[idx];
        if (!string.Equals(ActivePage, page, StringComparison.Ordinal))
            ActivePage = page;
    }

    public bool HandleBackNavigation()
    {
        // PS6: B inside an opened menu returns focus to the quick-guide dock first.
        if (IsPs6Theme && Ps6ListFocused)
        {
            Ps6ListFocused = false;
            return true;
        }

        if (ShowChatWindow)
        {
            CloseChatWindow();
            return true;
        }

        if (IsXb360Theme && Xb360ToolsSubMode)
        {
            Xb360ToolsSubMode = false;
            return true;
        }

        if (IsXb360Theme && Xb360RecentSubMode)
        {
            Xb360RecentSubMode = false;
            return true;
        }

        // XB360 friends sub-navigation: context menu open → close it first.
        if (IsXb360Theme && Xb360FriendsSubMode && Xb360FriendContextMenuOpen)
        {
            Xb360FriendContextMenuOpen = false;
            NotifyXb360FriendContextProps();
            return true;
        }

        // XB360 friends sub-navigation: in friend list → return to center item list.
        if (IsXb360Theme && Xb360FriendsSubMode)
        {
            Xb360FriendsSubMode = false;
            return true;
        }

        // XB360: if a side blade is active, return to the main center list.
        if (IsXb360Theme && Xb360BladeId != "main")
        {
            Xb360BladeId = "main";
            return true;
        }

        if (!IsHomePage)
        {
            ActivePage = "home";
            return true;
        }

        return false;
    }

    public void MoveHubSelection(int delta)
    {
        // XB360 uses MoveXb360Blade / MoveXb360CenterItem instead.
        if (IsXb360Theme) return;
        if (IsWiiTheme) { MoveHubItem(delta); return; }

        var navigationOrder = GetCurrentNavigationOrder();
        if (navigationOrder.Length == 0) return;
        // Steam clamps at the ends (no jarring jump across all tabs); other themes wrap in both directions.
        int next = IsSteamBpmTheme || IsXbOneTheme || IsPs6Theme
            ? Math.Clamp(SelectedHubIndex + delta, 0, navigationOrder.Length - 1)
            : ((SelectedHubIndex + delta) % navigationOrder.Length + navigationOrder.Length) % navigationOrder.Length;
        SelectedHubIndex = next;
    }

    // ── Quick settings toggles (settings blade) ───────────────────────────
    /// <summary>Wired by MainViewModel so the guide can flip a few common settings.</summary>
    public SettingsViewModel? SettingsVm { get; set; }

    [RelayCommand] private void QuickToggleIntro()    => QuickToggle(v => v.ShowIntroVideo = !v.ShowIntroVideo);
    [RelayCommand] private void QuickToggleMinimize() => QuickToggle(v => v.MinimizeOnGameLaunch = !v.MinimizeOnGameLaunch);
    [RelayCommand] private void QuickToggleFriendOnline() => QuickToggle(v => v.NotifyFriendOnline = !v.NotifyFriendOnline);

    private void QuickToggle(Action<SettingsViewModel> flip)
    {
        if (SettingsVm == null) return;
        flip(SettingsVm);
        SettingsVm.SaveCommand.Execute(null);
    }

    // ── XB360 recent-games submenu (5 recent + "All") ─────────────────────
    public sealed partial class Xb360RecentRow : ObservableObject
    {
        public string Title { get; init; } = "";
        public string Subtitle { get; init; } = "";
        public LocalGameCardVm? Card { get; init; }
        [ObservableProperty] private bool _isHighlighted;
    }

    [ObservableProperty] private bool _xb360RecentSubMode;
    [ObservableProperty] private int  _xb360RecentIndex;
    public ObservableCollection<Xb360RecentRow> Xb360RecentRows { get; } = new();

    [RelayCommand]
    private void OpenXb360Recent()
    {
        Xb360RecentRows.Clear();
        foreach (var g in RecentGames.Take(MaxRecentGames))
            Xb360RecentRows.Add(new Xb360RecentRow { Title = g.EffectiveTitle, Subtitle = g.Platform, Card = g });
        Xb360RecentRows.Add(new Xb360RecentRow { Title = "All", Subtitle = "Open games library" });
        Xb360RecentIndex = 0;
        RefreshXb360RecentRows();
        Xb360RecentSubMode = true;
    }

    [RelayCommand]
    private void ActivateXb360RecentRowItem(Xb360RecentRow? row)
    {
        if (row == null) return;
        Xb360RecentIndex = Xb360RecentRows.IndexOf(row);
        ActivateXb360RecentRow();
    }

    private void ActivateXb360RecentRow()
    {
        if (Xb360RecentIndex < 0 || Xb360RecentIndex >= Xb360RecentRows.Count) return;
        var row = Xb360RecentRows[Xb360RecentIndex];
        if (row.Card != null) LaunchRecentGameCommand.Execute(row.Card);
        else OpenLibraryPageCommand.Execute(null);
    }

    private void RefreshXb360RecentRows()
    {
        for (int i = 0; i < Xb360RecentRows.Count; i++)
            Xb360RecentRows[i].IsHighlighted = i == Xb360RecentIndex;
    }

    /// <summary>Moves the Up/Down cursor within the XB360 center item list.</summary>
    public void MoveXb360CenterItem(int delta)
    {
        if (!IsXb360Theme || Xb360BladeId != "main") return;

        if (Xb360ToolsSubMode)
        {
            MoveHubItem(delta);
            return;
        }

        if (Xb360RecentSubMode)
        {
            Xb360RecentIndex = Math.Clamp(Xb360RecentIndex + delta, 0, Xb360RecentRows.Count - 1);
            RefreshXb360RecentRows();
            return;
        }

        // When in friends sub-navigation, navigate the friend list instead.
        if (Xb360FriendsSubMode)
        {
            MoveXb360FriendSelection(delta);
            return;
        }

        Xb360CenterIndex = Math.Clamp(Xb360CenterIndex + delta, 0, Xb360CenterItemKeys.Length - 1);
    }

    partial void OnXb360SelectedFriendIndexChanged(int value) => RefreshXb360FriendHighlight();
    partial void OnXb360FriendsSubModeChanged(bool value)     => RefreshXb360FriendHighlight();

    /// <summary>Marks the friend row under the cursor so the right-hand list shows a visible highlight.</summary>
    private void RefreshXb360FriendHighlight()
    {
        for (int i = 0; i < Friends.Count; i++)
            Friends[i].IsHighlighted = Xb360FriendsSubMode && i == Xb360SelectedFriendIndex;
    }

    /// <summary>Moves Up/Down within the friends sub-panel.</summary>
    public void MoveXb360FriendSelection(int delta)
    {
        if (!Xb360FriendsSubMode) return;
        if (Xb360FriendContextMenuOpen)
        {
            Xb360FriendContextIndex = Math.Clamp(Xb360FriendContextIndex + delta, 0, Xb360FriendContextOptions.Length - 1);
            NotifyXb360FriendContextProps();
            return;
        }
        if (Friends.Count == 0) return;
        Xb360SelectedFriendIndex = Math.Clamp(Xb360SelectedFriendIndex + delta, 0, Friends.Count - 1);
        RefreshXb360FriendHighlight();
        OnPropertyChanged(nameof(Xb360HighlightedFriendUsername));
    }

    /// <summary>Activates (A button) the current item in the friends sub-panel.</summary>
    [RelayCommand]
    private void OpenXb360Tools()
    {
        Xb360CenterIndex = Array.IndexOf(Xb360CenterItemKeys, "tools");
        ActivateSelectedHub();
    }

    public void ActivateXb360FriendItem()
    {
        if (!Xb360FriendsSubMode) return;

        if (Xb360FriendContextMenuOpen)
        {
            ExecuteXb360FriendContextAction();
            return;
        }

        // Open the context menu for the highlighted friend.
        if (Friends.Count == 0) return;
        Xb360FriendContextIndex = 0;
        Xb360FriendContextMenuOpen = true;
        NotifyXb360FriendContextProps();
    }

    /// <summary>Executes the currently-highlighted friend context action.</summary>
    private void ExecuteXb360FriendContextAction()
    {
        string username = Xb360HighlightedFriendUsername;
        if (string.IsNullOrEmpty(username)) return;

        switch (Xb360FriendContextOptions[Xb360FriendContextIndex])
        {
            case "view":
                Xb360FriendContextMenuOpen = false;
                NotifyXb360FriendContextProps();
                ViewFriendCommand.Execute(username);
                break;
            case "invite":
                Xb360FriendContextMenuOpen = false;
                NotifyXb360FriendContextProps();
                _ = InviteFriendCommand.ExecuteAsync(username);
                break;
            case "message":
                Xb360FriendContextMenuOpen = false;
                NotifyXb360FriendContextProps();
                _ = MessageFriendCommand.ExecuteAsync(username);
                break;
        }
    }

    private void NotifyXb360FriendContextProps()
    {
        OnPropertyChanged(nameof(Xb360FriendContextMenuOpen));
        OnPropertyChanged(nameof(Xb360FriendContextView));
        OnPropertyChanged(nameof(Xb360FriendContextInvite));
        OnPropertyChanged(nameof(Xb360FriendContextMessage));
        OnPropertyChanged(nameof(Xb360HighlightedFriendUsername));
    }

    /// <summary>Moves the Left/Right selection between XB360 blade tabs.</summary>
    public void MoveXb360Blade(int delta)
    {
        if (!IsXb360Theme) return;
        int idx = Array.IndexOf(Xb360BladeOrder, Xb360BladeId);
        if (idx < 0) idx = 2; // default: "main"
        SetXb360Blade(Xb360BladeOrder[Math.Clamp(idx + delta, 0, Xb360BladeOrder.Length - 1)]);
    }

    /// <summary>LB / RB: cycles games ↔ profile ↔ main ↔ media ↔ settings, wrapping at the ends.</summary>
    public void CycleXb360Blade(int delta)
    {
        if (!IsXb360Theme) return;
        int idx = Array.IndexOf(Xb360BladeOrder, Xb360BladeId);
        if (idx < 0) idx = 2;
        int n = Xb360BladeOrder.Length;
        SetXb360Blade(Xb360BladeOrder[((idx + delta) % n + n) % n]);
    }

    private void SetXb360Blade(string id)
    {
        Xb360RecentSubMode = false;
        Xb360FriendsSubMode = false;
        Xb360FriendContextMenuOpen = false;
        Xb360BladeId = id;
    }

    public void ActivateSelectedHub()
    {
        if (IsXb360Theme)
        {
            ActivateXb360Current();
            return;
        }

        // PS6: A on a dock tab enters its menu; the cursor only moves once focus is inside.
        if (IsPs6Theme && !Ps6ListFocused)
        {
            if (HubActions.Any(a => a.IsActionable))
            {
                Ps6ListFocused = true;
                return;
            }
        }
        else if (ActivateHubAction()) return;

        var navigationOrder = GetCurrentNavigationOrder();
        if (SelectedHubIndex < 0 || SelectedHubIndex >= navigationOrder.Length) return;
        var page = navigationOrder[SelectedHubIndex];
        ActivePage = page;
    }

    /// <summary>Activates the current XB360 selection (Enter / A-button).</summary>
    private void ActivateXb360Current()
    {
        switch (Xb360BladeId)
        {
            case "media":
                OpenMediaPageCommand.Execute(null);
                return;
            case "settings":
                OpenSettingsPageCommand.Execute(null);
                return;
            case "profile":
                OpenProfilePageCommand.Execute(null);
                return;
            case "games":
                OpenLibraryPageCommand.Execute(null);
                return;
        }

        if (Xb360ToolsSubMode)
        {
            ActivateHubAction();
            return;
        }

        if (Xb360RecentSubMode)
        {
            ActivateXb360RecentRow();
            return;
        }

        // If already in friends sub-navigation, delegate to that handler.
        if (Xb360FriendsSubMode)
        {
            ActivateXb360FriendItem();
            return;
        }

        // Center list: primary action for cursor item.
        if (Xb360CenterIndex < 0 || Xb360CenterIndex >= Xb360CenterItemKeys.Length) return;
        switch (Xb360CenterItemKeys[Xb360CenterIndex])
        {
            case "home":
                GoToGameOsHomeCommand.Execute(null);
                break;
            case "friends":
                // Enter the friends sub-navigation panel.
                if (Friends.Count > 0)
                {
                    Xb360SelectedFriendIndex = 0;
                    Xb360FriendContextMenuOpen = false;
                    Xb360FriendsSubMode = true;
                    RefreshXb360FriendHighlight();
                    NotifyXb360FriendContextProps();
                    OnPropertyChanged(nameof(Xb360HighlightedFriendUsername));
                }
                break;
            case "achievements":
                ActivePage = "achievements";
                break;
            case "inbox":
                OpenInboxPageCommand.Execute(null);
                break;
            case "notifications":
                OpenBrowserCommand.Execute(null);
                break;
            case "recent":
                OpenXb360RecentCommand.Execute(null);
                break;
            case "downloads":
                OpenDownloadsPageCommand.Execute(null);
                break;
            case "tools":
                if (HubActions.Any(a => a.IsActionable))
                {
                    HubActionIndex = Array.FindIndex(HubActions.ToArray(), a => a.IsActionable);
                    Xb360ToolsSubMode = true;
                }
                break;
            case "exit":
                PowerSignOutCommand.Execute(null);
                break;
        }
    }

    private void UpdateMenuHeader(string page)
    {
        switch (page)
        {
            case "home":
                MenuTitle = "Home";
                MenuSubtitle = "Return to the home screen.";
                break;
            case "switcher":
                MenuTitle = "Switcher";
                MenuSubtitle = "Switch between launcher pages quickly.";
                break;
            case "recent":
                MenuTitle = "Recent Games";
                MenuSubtitle = "View and launch your recent games.";
                break;
            case "notifications":
                MenuTitle = "Notifications";
                MenuSubtitle = "Review invites and unread messages.";
                break;
            case "downloads":
                MenuTitle = "Downloads";
                MenuSubtitle = "Manage downloads, pause, resume and add links.";
                RefreshDownloadsSummary();
                break;
            case "guides":
                MenuTitle = "Guides";
                MenuSubtitle = IsPlayingGame ? $"Walkthroughs and links saved for {CurrentGameTitle}." : "Start a game to see its walkthroughs and links.";
                break;
            case "friends":
                MenuTitle = "Friends";
                MenuSubtitle = "View online status and open profiles.";
                break;
            case "inbox":
                MenuTitle = "Inbox";
                MenuSubtitle = "Open your messages and party invites.";
                break;
            case "media":
                MenuTitle = "Media";
                MenuSubtitle = "Control global media playback.";
                break;
            case "settings":
                MenuTitle = "Settings";
                MenuSubtitle = "Open launcher settings.";
                break;
            case "browser":
                MenuTitle = "Browser";
                MenuSubtitle = "Open the built-in web browser.";
                break;
            case "power":
                MenuTitle = "Power";
                MenuSubtitle = "Sign out, switch account, or exit Game.OS.";
                break;
            case "achievements":
                MenuTitle = "Achievements";
                MenuSubtitle = "View current game achievement progress.";
                break;
            default:
                MenuTitle = "Quick Menu";
                MenuSubtitle = "Choose an option.";
                break;
        }
    }

    [RelayCommand]
    private void ExitGame()
    {
        OnExitGame?.Invoke();
        OnDismiss?.Invoke();
    }

    [RelayCommand]
    private void Dismiss() { Keyboard.Close(); OnDismiss?.Invoke(); }

    [RelayCommand] private void SelectHome() => ActivePage = "home";
    [RelayCommand] private void SelectSwitcher() => ActivePage = "switcher";
    [RelayCommand] private void SelectRecentGames() => ActivePage = "recent";
    [RelayCommand] private void SelectNotifications() => ActivePage = "notifications";
    [RelayCommand] private void SelectDownloads() => ActivePage = "downloads";
    [RelayCommand] private void SelectFriends() => ActivePage = "friends";
    [RelayCommand] private void SelectInbox() => ActivePage = "inbox";
    [RelayCommand] private void SelectBrowser() => ActivePage = "browser";
    [RelayCommand] private void SelectGuides() => ActivePage = "guides";
    [RelayCommand] private void SelectMedia() => ActivePage = "media";
    [RelayCommand] private void SelectPower() => ActivePage = "power";
    [RelayCommand] private void OpenAchievements() => ActivePage = "achievements";
    [RelayCommand] private void BackToHome() => ActivePage = "home";
    [RelayCommand] private void OpenSettingsPage()
    {
        OnNavigatePage?.Invoke("settings");
        OnRequestLauncherForeground?.Invoke();
        OnDismiss?.Invoke();
    }
    [RelayCommand] private void GoToGameOsHome()
    {
        OnNavigatePage?.Invoke("dashboard");
        OnRequestLauncherForeground?.Invoke();
        OnDismiss?.Invoke();
    }

    [RelayCommand]
    private void OpenPageFromSwitcher(QuickMenuSwitcherItemVm? item)
    {
        if (item == null || string.IsNullOrWhiteSpace(item.PageKey)) return;
        OnNavigatePage?.Invoke(item.PageKey);
        OnRequestLauncherForeground?.Invoke();
        OnDismiss?.Invoke();
    }

    [RelayCommand]
    private void LaunchRecentGame(LocalGameCardVm? card)
    {
        if (card == null) return;
        OnLaunchRecentGame?.Invoke(card);
        OnDismiss?.Invoke();
    }

    // ── Pending invites / watch parties / mod shares ────────────────────────
    public ObservableCollection<QuickNotificationVm> Notifications { get; } = new();
    public bool HasNotifications => Notifications.Count > 0;
    public Func<QuickNotificationVm, Task>? OnAcceptNotification { get; set; }
    public Func<QuickNotificationVm, Task>? OnDeclineNotification { get; set; }

    public void SetNotifications(System.Collections.Generic.IEnumerable<QuickNotificationVm> items)
    {
        Notifications.Clear();
        foreach (var n in items) Notifications.Add(n);
        OnPropertyChanged(nameof(HasNotifications));
    }

    [RelayCommand]
    private async Task AcceptNotification(QuickNotificationVm? n)
    {
        if (n == null || OnAcceptNotification == null) return;
        try { await OnAcceptNotification(n); } catch { }
        Notifications.Remove(n);
        OnPropertyChanged(nameof(HasNotifications));
    }

    [RelayCommand]
    private async Task DeclineNotification(QuickNotificationVm? n)
    {
        if (n == null || OnDeclineNotification == null) return;
        try { await OnDeclineNotification(n); } catch { }
        Notifications.Remove(n);
        OnPropertyChanged(nameof(HasNotifications));
    }

    [RelayCommand]
    private void OpenNotificationsPage()
    {
        OnNavigatePage?.Invoke("inbox");
        OnRequestLauncherForeground?.Invoke();
        OnDismiss?.Invoke();
    }

    [RelayCommand]
    private void OpenDownloadsPage()
    {
        OnNavigatePage?.Invoke("downloads");
        OnRequestLauncherForeground?.Invoke();
        OnDismiss?.Invoke();
    }

    [RelayCommand]
    private void OpenInboxPage()
    {
        OnNavigatePage?.Invoke("inbox");
        OnRequestLauncherForeground?.Invoke();
        OnDismiss?.Invoke();
    }

    [RelayCommand]
    private void OpenFriendsPage()
    {
        // In XB360 Guide mode, navigate to the Friends sub-page within the overlay.
        // In all other modes, navigate the launcher and close the menu.
        if (IsXb360Theme)
        {
            ActivePage = "friends";
            return;
        }
        OnNavigatePage?.Invoke("friends");
        OnRequestLauncherForeground?.Invoke();
        OnDismiss?.Invoke();
    }

    [RelayCommand]
    private void OpenProfilePage()
    {
        OnNavigatePage?.Invoke("profile");
        OnRequestLauncherForeground?.Invoke();
        OnDismiss?.Invoke();
    }

    [RelayCommand]
    private void OpenLibraryPage()
    {
        OnNavigatePage?.Invoke("library");
        OnRequestLauncherForeground?.Invoke();
        OnDismiss?.Invoke();
    }

    [RelayCommand]
    private void OpenStorePage()
    {
        OnNavigatePage?.Invoke("store");
        OnRequestLauncherForeground?.Invoke();
        OnDismiss?.Invoke();
    }

    [RelayCommand]
    private void OpenMediaPage()
    {
        OnNavigatePage?.Invoke("media");
        OnRequestLauncherForeground?.Invoke();
        OnDismiss?.Invoke();
    }

    [RelayCommand]
    private void SwitchToXb360Blade(string? bladeId)
    {
        if (IsXb360Theme && bladeId != null)
            Xb360BladeId = bladeId;
    }

    [RelayCommand]
    private void OpenBrowser()
    {
        OnOpenBrowser?.Invoke();
        OnDismiss?.Invoke();
    }

    [RelayCommand]
    private void PowerSignOut()
    {
        OnSignOut?.Invoke();
        OnDismiss?.Invoke();
    }

    [RelayCommand]
    private void PowerSwitchAccount()
    {
        OnSwitchAccount?.Invoke();
        OnDismiss?.Invoke();
    }

    [RelayCommand]
    private void PowerExitApplication()
    {
        OnExitApplication?.Invoke();
    }

    [RelayCommand]
    private void MediaPrevious()
    {
        OnMediaPrevious?.Invoke();
        MediaStatusLabel = MediaStatusProvider?.Invoke() ?? "Previous track";
    }

    [RelayCommand]
    private void MediaPlayPause()
    {
        OnMediaPlayPause?.Invoke();
        MediaStatusLabel = MediaStatusProvider?.Invoke() ?? "Play / Pause";
    }

    [RelayCommand]
    private void MediaNext()
    {
        OnMediaNext?.Invoke();
        MediaStatusLabel = MediaStatusProvider?.Invoke() ?? "Next track";
    }

    [RelayCommand]
    private void MediaSeekBack()
    {
        OnMediaSeekBack?.Invoke();
        MediaStatusLabel = MediaStatusProvider?.Invoke() ?? "Skipped back";
    }

    [RelayCommand]
    private void MediaSeekForward()
    {
        OnMediaSeekForward?.Invoke();
        MediaStatusLabel = MediaStatusProvider?.Invoke() ?? "Skipped forward";
    }

    [RelayCommand]
    private void MediaFullScreen()
    {
        OnMediaFullScreen?.Invoke();
        OnRequestLauncherForeground?.Invoke();
        OnDismiss?.Invoke();
    }

    [RelayCommand]
    private void OpenMusicPage()
    {
        OnOpenMusicPage?.Invoke();
        OnRequestLauncherForeground?.Invoke();
        OnDismiss?.Invoke();
    }

    [RelayCommand]
    private void AddFriend() =>
        Keyboard.Open("", "Add friend — username", _ => { },
                      t => { if (!string.IsNullOrWhiteSpace(t)) _ = SendFriendRequestAsync(t.Trim()); });

    private async Task SendFriendRequestAsync(string username)
    {
        if (OnSendFriendRequest == null) { InviteStatusMessage = "Sign in to add friends."; return; }
        try
        {
            InviteStatusMessage = await OnSendFriendRequest(username)
                ? $"Friend request sent to {username}."
                : "Friend request was not sent.";
        }
        catch (Exception ex) { InviteStatusMessage = $"Could not send request: {ex.Message}"; }
    }

    [RelayCommand]
    private async Task InviteFriend(string friendUsername)
    {
        if (string.IsNullOrWhiteSpace(friendUsername)) return;
        await InviteFriendWithConnection(friendUsername, "Game.OS room");
    }

    private async Task InviteFriendWithConnection(string friendUsername, string connectionType)
    {
        if (string.IsNullOrWhiteSpace(friendUsername) ||
            string.IsNullOrWhiteSpace(connectionType))
            return;

        string gameName = (CurrentGameTitle ?? "").Trim();
        string platform = string.IsNullOrWhiteSpace(CurrentGamePlatform) ? "PC" : CurrentGamePlatform.Trim();
        if (string.IsNullOrWhiteSpace(gameName))
        {
            InviteStatusMessage = "Start a game first, then send an invite from Quick Menu.";
            return;
        }

        if (OnInviteFriend == null)
        {
            InviteStatusMessage = "Invite service is unavailable right now.";
            return;
        }

        InviteStatusMessage = "";
        try
        {
            bool sent = await OnInviteFriend(friendUsername, gameName, platform, connectionType);
            InviteStatusMessage = sent
                ? $"Invite sent: {friendUsername} → {gameName} ({platform}, {connectionType})"
                : "Invite was not sent.";
        }
        catch (Exception ex)
        {
            InviteStatusMessage = $"Invite failed: {ex.Message}";
        }
    }

    [RelayCommand]
    private void ViewFriend(string friendUsername)
    {
        if (string.IsNullOrWhiteSpace(friendUsername)) return;
        OnViewFriendProfile?.Invoke(friendUsername);
        OnDismiss?.Invoke();
    }

    [RelayCommand]
    private async Task MessageFriend(string friendUsername)
    {
        if (string.IsNullOrWhiteSpace(friendUsername)) return;

        ChatFriendUsername = friendUsername;
        ChatError = "";
        NewChatMessage = "";
        ShowChatWindow = true;
        ChatMessages.Clear();

        if (OnLoadConversation == null) return;

        IsChatBusy = true;
        try
        {
            var messages = await OnLoadConversation(friendUsername);
            foreach (var message in messages.OrderBy(m => m.SentAt))
                ChatMessages.Add(message);
        }
        catch (Exception ex)
        {
            ChatError = $"Could not load messages: {ex.Message}";
        }
        finally
        {
            IsChatBusy = false;
        }
    }

    [RelayCommand]
    private async Task SendChatMessage()
    {
        if (string.IsNullOrWhiteSpace(NewChatMessage) ||
            string.IsNullOrWhiteSpace(ChatFriendUsername) ||
            OnSendMessage == null) return;

        string text = NewChatMessage.Trim();
        NewChatMessage = "";
        ChatError = "";
        IsChatBusy = true;
        try
        {
            bool sent = await OnSendMessage(ChatFriendUsername, text);
            if (!sent)
            {
                ChatError = "Message was not sent.";
                NewChatMessage = text;
                return;
            }

            ChatMessages.Add(new Message
            {
                From = "You",
                Text = text,
                SentAt = DateTimeOffset.UtcNow.ToString("o"),
            });
        }
        catch (Exception ex)
        {
            ChatError = $"Send failed: {ex.Message}";
            NewChatMessage = text;
        }
        finally
        {
            IsChatBusy = false;
        }
    }

    [RelayCommand]
    private void CloseChatWindow()
    {
        ShowChatWindow = false;
        ChatFriendUsername = "";
        ChatError = "";
        NewChatMessage = "";
        ChatMessages.Clear();
    }

    /// <summary>Replaces the achievement list and progress label (safe to call while the menu is open).</summary>
    public void UpdateAchievements(System.Collections.Generic.IReadOnlyList<Achievement> achievements)
    {
        int unlocked = achievements.Count(a => a.IsUnlocked);
        AchievementsUnlocked = unlocked;
        AchievementsTotal = achievements.Count;
        HasAchievementsProgress = achievements.Count > 0;
        AchievementsLabel = achievements.Count > 0
            ? $"{unlocked} / {achievements.Count} unlocked"
            : "";

        Achievements.Clear();
        foreach (var achievement in achievements
                     .OrderByDescending(a => a.IsUnlocked))
        {
            Achievements.Add(new QuickMenuAchievementVm
            {
                Name = achievement.Name,
                Description = achievement.Description,
                IsUnlocked = achievement.IsUnlocked,
            });
        }
        HasAchievements = Achievements.Count > 0;
    }

    /// <summary>Replaces the friend lists; also used to refresh them while the guide is already open.</summary>
    public void UpdateFriends(
        System.Collections.Generic.IReadOnlyList<FriendPresenceVm> onlineFriends,
        System.Collections.Generic.IReadOnlyList<FriendPresenceVm> allFriends)
    {
        OnlineFriends.Clear();
        foreach (var f in onlineFriends)
            OnlineFriends.Add(f);
        HasOnlineFriends = OnlineFriends.Count > 0;

        Friends.Clear();
        foreach (var f in allFriends.OrderByDescending(f => f.IsOnline).ThenBy(f => f.Username, StringComparer.OrdinalIgnoreCase))
            Friends.Add(f);
        HasFriends = Friends.Count > 0;
    }

    public void Refresh(
        string? currentUsername,
        string? currentGameTitle,
        string? currentGamePlatform,
        DateTime? sessionStartedAt,
        System.Collections.Generic.IReadOnlyList<FriendPresenceVm> onlineFriends,
        System.Collections.Generic.IReadOnlyList<FriendPresenceVm> allFriends,
        int unreadCount,
        string? lastMessage,
        int unlockedAchievements,
        int totalAchievements,
        System.Collections.Generic.IReadOnlyList<Achievement> achievements,
        System.Collections.Generic.IReadOnlyList<LocalGameCardVm>? recentGames,
        string activePageKey,
        int pendingDownloadCount,
        string quickMenuTheme)
    {
        QuickMenuTheme = NormaliseQuickMenuTheme(quickMenuTheme);
        CurrentUsername = currentUsername ?? "";
        CurrentGamePlatform = currentGamePlatform ?? "";
        Xb360CurrentTimeLabel = DateTime.Now.ToString("h:mm tt");
        IsPlayingGame = !string.IsNullOrEmpty(currentGameTitle);
        CurrentGameTitle = currentGameTitle ?? "";
        ActivePage = "home";
        SelectedHubIndex = 0;
        Xb360CenterIndex = 0;
        Xb360BladeId = "main";
        // Reset friends sub-navigation state.
        Xb360FriendsSubMode = false;
        Xb360RecentSubMode = false;
        Xb360SelectedFriendIndex = 0;
        Xb360FriendContextMenuOpen = false;
        Xb360FriendContextIndex = 0;
        NotifyXb360FriendContextProps();
        CloseChatWindow();

        if (IsPlayingGame && sessionStartedAt.HasValue)
        {
            var elapsed = DateTime.UtcNow - sessionStartedAt.Value;
            int mins = (int)elapsed.TotalMinutes;
            CurrentSessionLabel = mins < 60 ? $"Playing for {mins}m" : $"Playing for {mins / 60}h {mins % 60}m";
        }
        else
        {
            CurrentSessionLabel = "Not playing";
        }

        UpdateFriends(onlineFriends, allFriends);

        UnreadMessageCount = unreadCount;
        LastMessagePreview = lastMessage ?? "";
        HasUnreadMessages = unreadCount > 0;

        PendingDownloadCount = Math.Max(0, pendingDownloadCount);

        RecentGames.Clear();
        if (recentGames != null)
        {
            foreach (var card in recentGames.Take(MaxRecentGames))
                RecentGames.Add(card);
        }

        SwitcherItems.Clear();
        AddSwitcher("dashboard", "Home", "Return to dashboard", activePageKey);
        AddSwitcher("library", "Library", "Browse installed games", activePageKey);
        AddSwitcher("store", "Store", "Browse game store", activePageKey);
        AddSwitcher("friends", "Friends", "View friend presence", activePageKey);
        AddSwitcher("inbox", "Inbox", "Messages and invites", activePageKey);
        AddSwitcher("profile", "Profile", "View profile and stats", activePageKey);
        AddSwitcher("settings", "Settings", "System and app settings", activePageKey);

        AchievementsUnlocked = unlockedAchievements;
        AchievementsTotal = totalAchievements;
        HasAchievementsProgress = totalAchievements > 0;
        AchievementsLabel = totalAchievements > 0
            ? $"{unlockedAchievements} / {totalAchievements} unlocked"
            : "";

        UpdateAchievements(achievements);
        MediaStatusLabel = "Media controls are ready.";
        RebuildHubActions();
    }

    // LB/RB and ◀/▶ must follow the on-screen tab order of each guide layout.
    private string[] GetCurrentNavigationOrder() =>
        IsPs6Theme ? Ps6HubOrder : IsXbOneTheme ? XbOneHubOrder : HubOrder;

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
        return "PS5";
    }

    private void AddSwitcher(string pageKey, string title, string subtitle, string activePageKey)
    {
        SwitcherItems.Add(new QuickMenuSwitcherItemVm
        {
            PageKey = pageKey,
            Title = title,
            Subtitle = subtitle,
            IsActive = string.Equals(pageKey, activePageKey, StringComparison.OrdinalIgnoreCase),
        });
    }
}

public class FriendPresenceVm : System.ComponentModel.INotifyPropertyChanged
{
    public event System.ComponentModel.PropertyChangedEventHandler? PropertyChanged;
    private bool _isHighlighted;
    /// <summary>True while the XB360 guide cursor is on this friend row (right-hand list).</summary>
    public bool IsHighlighted
    {
        get => _isHighlighted;
        set
        {
            if (_isHighlighted == value) return;
            _isHighlighted = value;
            PropertyChanged?.Invoke(this, new System.ComponentModel.PropertyChangedEventArgs(nameof(IsHighlighted)));
        }
    }

    public string Username { get; set; } = "";
    public string CurrentGame { get; set; } = "";
    public string Status { get; set; } = "Online";
    public bool IsOnline => !string.Equals(Status, "Offline", StringComparison.OrdinalIgnoreCase);
    public bool IsPlaying => IsOnline && !string.IsNullOrEmpty(CurrentGame);
    public string StatusLabel => IsPlaying ? $"Playing {CurrentGame}" : Status;
}

public class QuickMenuAchievementVm
{
    public string Name { get; set; } = "";
    public string Description { get; set; } = "";
    public bool IsUnlocked { get; set; }
    public string StatusLabel => IsUnlocked ? "Unlocked" : "Locked";
    public string StatusIcon => IsUnlocked ? "✅" : "🔒";
}

public class QuickMenuSwitcherItemVm
{
    public string PageKey { get; set; } = "";
    public string Title { get; set; } = "";
    public string Subtitle { get; set; } = "";
    public bool IsActive { get; set; }
}

/// <summary>An actionable Quick Guide notification (game invite, watch party or shared mod).</summary>
public class QuickNotificationVm
{
    public string Id { get; set; } = "";
    public string Glyph { get; set; } = "🔔";
    public string Title { get; set; } = "";
    public string Detail { get; set; } = "";
    public bool IsFresh { get; set; }
    public object? Source { get; set; }
}
