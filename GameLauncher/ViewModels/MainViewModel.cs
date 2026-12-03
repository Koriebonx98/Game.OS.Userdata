using System;
using System.Collections.Generic;
using System.Collections.Concurrent;
using System.IO;
using System.Linq;
using System.Net;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using GameLauncher.Models;
using GameLauncher.Services;

namespace GameLauncher.ViewModels;

/// <summary>
/// Root view-model that owns navigation and the shared session state.
/// </summary>
public partial class MainViewModel : ViewModelBase, IDisposable
{
    private readonly GameOsClient            _client;
    private readonly GameScannerService      _scanner;
    private readonly SessionCacheService     _sessionCache;
    private readonly OfflineDataCacheService _offlineCache   = new();
    private readonly PendingChangesService   _pendingChanges = new();
    private readonly PlaytimeService         _playtimeSvc    = new();

    /// <summary>
    /// Per-system metadata cache — shared across all logged-in accounts on this machine.
    /// Initialised at startup (no username required) since covers and achievements are
    /// the same data regardless of which user is signed in.
    /// </summary>
    private readonly GameMetadataCacheService _metadataCache = new GameMetadataCacheService();

    /// <summary>Timestamp of the last successful periodic sync (used by the Settings label).</summary>
    private DateTime _lastSyncedAt = DateTime.MinValue;
    /// <summary>Timestamp of the last self-heal run that synced Steam-cached games to the cloud library.</summary>
    private DateTime _lastSteamHealAt = DateTime.MinValue;
    private readonly SemaphoreSlim _manualSyncSemaphore = new(1, 1);
    private readonly SemaphoreSlim _syncRefreshSemaphore = new(1, 1);
    private readonly SemaphoreSlim _libraryCacheSemaphore = new(1, 1);
    private readonly SemaphoreSlim _localCacheSemaphore = new(1, 1);
    private CancellationTokenSource? _manualSyncCts;
    private readonly ConcurrentDictionary<string, CancellationTokenSource> _exophasePollers =
        new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, int> _achievementTotalCache =
        new(StringComparer.OrdinalIgnoreCase);
    private static readonly TimeSpan ExophasePollInterval = TimeSpan.FromMinutes(1);
    private int _startupBegun;
    private int _libraryCacheQueued;
    private int _localCacheQueued;

    // ── Sync status (shown in the bottom-right overlay) ────────────────────
    /// <summary>True while any background metadata cache task is running.</summary>
    [ObservableProperty] private bool   _isCachingGames;
    /// <summary>Human-readable description of the game currently being cached, e.g. "Caching The Witcher 3…".</summary>
    [ObservableProperty] private string _cacheSyncLabel = "";

    /// <summary>
    /// Reference count of concurrent background cache tasks.
    /// The sync indicator is shown while this is &gt; 0 and hidden when it reaches 0.
    /// Incremented/decremented via <see cref="System.Threading.Interlocked"/> for thread safety.
    /// </summary>
    private int _cacheTaskCount = 0;
    private readonly object _cacheLabelGate = new();
    private long _lastCacheLabelUpdatedAt;
    private string _lastCacheLabelText = "";

    // ── Message polling ────────────────────────────────────────────────────
    /// <summary>Fires every 60 seconds after login to check for new direct messages.</summary>
    private Timer? _messagePoller;
    /// <summary>Latest known message timestamp per friend (sender username → ISO timestamp).</summary>
    private readonly Dictionary<string, string> _lastKnownMessageAt =
        new(StringComparer.OrdinalIgnoreCase);

    // ── Presence heartbeat ─────────────────────────────────────────────────
    /// <summary>
    /// Fires every 2 minutes to refresh the logged-in user's presence timestamp,
    /// mirroring the web app's setInterval(updatePresence, 2 * 60 * 1000) heartbeat.
    /// A user is considered Online when their lastSeen is &lt;5 min old.
    /// </summary>
    private Timer? _presenceTimer;
    private LfgService? _lfg;
    private readonly System.Threading.SemaphoreSlim _inviteRoomGate = new(1, 1);

    private async Task SendGameRoomInviteAsync(string friend, string game, string platform, string connectionType)
    {
        if (_lfg == null) throw new InvalidOperationException("Room service is unavailable.");
        if (string.IsNullOrWhiteSpace(platform)) platform = "PC";
        await _inviteRoomGate.WaitAsync();
        try
        {
            if (!_lfg.IsHosting)
            {
                await _lfg.HostAsync(game, platform, true);
                NotificationService.ShowDeveloperNotification("Room started", _lfg.ConnectionInfo);
            }
            else if (!string.Equals(_lfg.HostedGame, game, StringComparison.OrdinalIgnoreCase)
                || !string.Equals(_lfg.HostedPlatform, platform, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Close your current room before inviting friends to another game.");
            var invite = new GameInvite
            {
                GameName = game, Platform = platform, ConnectionType = connectionType,
                Kind = "game", RoomId = _lfg.HostedRoomId,
            };
            _lfg.PrepareInvite(invite);
            var inviteId = await _client.SendMessageInviteAsync(friend, invite);
            _lfg.WatchAcceptance(friend, inviteId, invite.LanVip);
        }
        finally { _inviteRoomGate.Release(); }
    }

    private async Task JoinInvitedRoomAsync(GameInvite invite)
    {
        // Online game-room invites are joined through the game relay, not the launcher LFG network.
        if (invite.IsOnlineGameInvite) return;
        if (string.IsNullOrWhiteSpace(invite.RoomId) || (invite.IsWatchParty && invite.StreamPort == null)) return;
        if (_lfg == null) throw new InvalidOperationException("Room service is unavailable.");
        if (_lfg.IsHosting && string.Equals(_lfg.HostedRoomId, invite.RoomId, StringComparison.Ordinal)) return;
        if (invite.IsP2pLan)
        {
            invite.AcceptEndpoint = await _lfg.JoinP2pAsync(invite);
            if (invite.IsWatchParty) return;
            DetailVm.LfgStatus = $"Joined {invite.From}'s room. {_lfg.ConnectionInfo}.";
            NotificationService.ShowDeveloperNotification($"Joined {invite.From}'s room",
                "The virtual network is connecting. Use the game's configured connection or join manually.");
            return;
        }
        await _lfg.JoinAsync(new LfgRoom
        {
            RoomId = invite.RoomId, Host = invite.From, Game = invite.GameName, Platform = invite.Platform,
        });
        if (invite.IsWatchParty) return;
        DetailVm.LfgStatus = $"Joined {invite.From}'s room. {_lfg.ConnectionInfo}. " +
            "Launch with a configured mod-client connect template, or join manually in the game/emulator.";
        NotificationService.ShowDeveloperNotification(
            $"Joined {invite.From}'s room",
            "Room connected. Configure a mod-client connect template or join manually in the game/emulator.");
    }

    // ── Friend presence poller ─────────────────────────────────────────────
    /// <summary>Fires every 2 minutes to detect when friends come online or start a game.</summary>
    private Timer? _friendPresencePoller;
    /// <summary>Last known presence per friend: username → (isOnline, currentGame).</summary>
    private readonly Dictionary<string, (bool IsOnline, string? CurrentGame)> _lastKnownFriendPresence =
        new(StringComparer.OrdinalIgnoreCase);
    /// <summary>True once the first friend-presence poll has completed (avoids false "online" bursts at login).</summary>
    private bool _friendPresenceInitialized;

    // ── Offline reconnect timer ────────────────────────────────────────────
    /// <summary>
    /// Fires every 5 minutes while the app is in Offline Mode to check whether
    /// a live server connection is available.  Stopped and disposed as soon as
    /// the app transitions back to Online Mode.
    /// </summary>
    private Timer? _offlineReconnectTimer;

    // ── Periodic sync timer ────────────────────────────────────────────────
    /// <summary>
    /// Fires every 5 minutes while the app is Online to check whether the remote
    /// user data (games, achievements) has changed and refresh the local cache if
    /// so.  Also re-runs the Games.Database update check to invalidate any stale
    /// platform caches.  Stopped when the app goes Offline.
    /// </summary>
    private Timer? _syncCheckTimer;

    // ── Sync-signal heartbeat poller ───────────────────────────────────────
    /// <summary>
    /// Fires every 30 seconds while the app is Online.  Reads the tiny
    /// sync-signal.json file (written by Device A when a play session ends) and,
    /// if the <c>lastActivityAt</c> timestamp has advanced, immediately calls
    /// <see cref="TryRefreshUserDataAsync"/> and <see cref="ApplyCloudPlaytimeAsync"/>
    /// so recently-played / playtime reflect the other device without waiting up
    /// to 5 minutes for the full sync-check timer to fire.
    /// </summary>
    private Timer? _heartbeatPoller;
    /// <summary>Last <c>lastActivityAt</c> value read from sync-signal.json.</summary>
    private string? _lastKnownSyncSignal;

    // ── Launcher update timer ───────────────────────────────────────────────
    /// <summary>
    /// Fires every 12 hours while the app is Online after a successful login to
    /// check GitHub Releases for a newer launcher build.
    /// </summary>
    private Timer? _launcherUpdateTimer;

    // ── Window minimize/restore actions (wired by MainWindow code-behind) ──
    /// <summary>
    /// Invoked on the UI thread when a game launches and the "Minimize on Game Launch"
    /// setting is enabled.  MainWindow subscribes to this to minimise the window.
    /// </summary>
    public Action? MinimizeWindowRequested { get; set; }

    /// <summary>
    /// Invoked on the UI thread when a tracked game exits and the "Minimize on Game Launch"
    /// setting is enabled.  MainWindow subscribes to this to restore the window.
    /// </summary>
    public Action? RestoreWindowRequested { get; set; }

    /// <summary>
    /// Invoked when the Quick Menu guide requests the launcher be brought to the foreground
    /// (e.g. pressing Home).  Unlike <see cref="RestoreWindowRequested"/>, this only
    /// unminimizes when necessary and never resizes an already-visible fullscreen window.
    /// </summary>
    public Action? BringToForegroundRequested { get; set; }

    // ── Session data ───────────────────────────────────────────────────────
    private string _broadcastError = "";
    private bool _broadcastStarting;

    /// <summary>Starts the public relay broadcast and marks the account live so the profile shows "Watch Stream".</summary>
    private async Task<bool> BeginBroadcastAsync(string title, bool allowControl = false)
    {
        try
        {
            var s = Services.AppSettingsService.Load();
            var (relayUrl, relayKey) = ResolveStreamRelay(s);
            string roomId, relay;
            if (Uri.TryCreate(relayUrl, UriKind.Absolute, out var ru) && (ru.Scheme == "http" || ru.Scheme == "https"))
            {
                try
                {
                    (roomId, relay) = await StreamHostService.StartBroadcastAsync(
                        relayUrl, relayKey, title, s.StreamAudioEnabled,
                        s.StreamFrameRate, s.StreamMaxWidth, s.StreamJpegQuality, allowControl);
                }
                catch { (roomId, relay) = await StartFreeBroadcastAsync(); }
            }
            else (roomId, relay) = await StartFreeBroadcastAsync();
            await _client.SetBroadcastAsync(new Models.BroadcastInfo
            {
                Live = true, RelayUrl = relay, RoomId = roomId, Title = title,
                StartedAt = DateTimeOffset.UtcNow.ToString("o")
            });
            return true;
        }
        catch (Exception ex) { _broadcastError = "Broadcast failed: " + ex.Message; return false; }
    }

    /// <summary>No relay configured: broadcast straight from this PC through a free public HTTPS tunnel (no PIN to watch).</summary>
    private static async Task<(string RoomId, string Relay)> StartFreeBroadcastAsync()
        => ("direct", await StreamHostService.StartPublicBroadcastAsync());

    /// <summary>
    /// The relay website / iOS viewers use: the user's own relay if set, otherwise the signed-in backend's built-in
    /// relay (authenticated with the account token), so watch parties reach the web with no setup.
    /// </summary>
    private (string Url, string Key) ResolveStreamRelay(Models.AppSettings s)
    {
        var custom = (s.StreamRelayUrl ?? "").Trim();
        if (custom.Length > 0) return (custom, s.StreamRelayKey ?? "");
        if (_client.IsBackendMode && !string.IsNullOrEmpty(Services.BackendApiService.BackendUrl))
            return (Services.BackendApiService.BackendUrl!, _client.Token ?? "");
        return ("", "");
    }

    private bool _directParty;
    private bool _partyOwnsRoom;

    /// <summary>
    /// Starts the party host. With no hosted relay configured the host streams directly: friends join the host's
    /// private virtual-LAN room and open its stream page with a temporary PIN.
    /// </summary>
    private async Task<(string? Room, string? Relay, int? Port, string? Pin)> BeginPartyHostAsync(WatchPartyRequest req)
    {
        var settings = Services.AppSettingsService.Load();
        if (Uri.TryCreate(ResolveStreamRelay(settings).Url, UriKind.Absolute, out var relayUri)
            && (relayUri.Scheme == "http" || relayUri.Scheme == "https")
            && OperatingSystem.IsWindows())
        {
            if (await BeginBroadcastAsync(req.Title, req.AllowControl))
                return (StreamHostService.BroadcastRoomId, StreamHostService.BroadcastRelayUrl, null, null);
            // Relay unreachable: fall back to a direct party over the private room.
        }
        try
        {
            if (_lfg == null) throw new InvalidOperationException("Room service is unavailable.");
            if (_lfg.IsHosting) throw new InvalidOperationException("Close your current room before starting a watch party.");
            await _lfg.HostAsync(req.Title, "Watch Party", true);
            _partyOwnsRoom = _directParty = true;
            var (port, pin) = StreamHostService.StartParty(req.AllowControl);
            return (_lfg.HostedRoomId, null, port, pin);
        }
        catch (Exception ex)
        {
            _broadcastError = "Watch party failed: " + ex.Message;
            await EndBroadcastAsync();
            return (null, null, null, null);
        }
    }

    /// <summary>Starts the party stream, invites the friends, and (optionally) waits for someone to accept before playback.</summary>
    private async Task<bool> RunWatchPartyAsync(WatchPartyRequest req, Action<IReadOnlyList<string>> report)
    {
        var (room, relay, streamPort, streamPin) = await BeginPartyHostAsync(req);
        if (room == null)
        {
            report(new[] { _broadcastError });
            await Task.Delay(2500);
            return false;
        }
        if (req.Cancel.IsCancellationRequested) { await EndBroadcastAsync(); return false; }

        var info = new { Relay = relay, Room = room };
        var status = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var ids = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var friend in req.Friends)
        {
            try
            {
                var watchInvite = new GameInvite
                {
                    GameName = req.Title, Kind = "watch", RoomId = info.Room, RelayUrl = info.Relay,
                    Platform = streamPort != null ? (req.AllowControl ? "Play together" : "Watch Party") : "",
                    StreamPort = streamPort, StreamPin = streamPin, Control = req.AllowControl,
                    ConnectionType = req.AllowControl ? "Play together" : "Watch Party",
                    MediaType = req.MediaType, Season = req.Season, Episode = req.Episode,
                };
                if (_directParty) _lfg?.PrepareInvite(watchInvite);
                ids[friend] = await _client.SendWatchInviteAsync(friend, watchInvite);
                if (_directParty) _lfg?.WatchAcceptance(friend, ids[friend], watchInvite.LanVip);
                status[friend] = "pending";
            }
            catch (Exception ex) { status[friend] = "failed: " + ex.Message; }
        }

        IReadOnlyList<string> Lines() => (_directParty && _lfg != null
            ? new[] { _lfg.ConnectionInfo } : Array.Empty<string>()).Concat(status.Select(kv => kv.Value switch
        {
            "accepted" => $"✓  {kv.Key} joined",
            "declined" => $"✕  {kv.Key} declined",
            "pending"  => $"⏳  Waiting for {kv.Key}…",
            _          => $"⚠  {kv.Key}: {kv.Value}",
        })).ToList();
        report(Lines());

        if (ids.Count == 0)
        {
            await EndBroadcastAsync();
            return false;
        }
        if (!req.WaitForAccept) return true;

        var deadline = DateTime.UtcNow.AddMinutes(3);
        while (DateTime.UtcNow < deadline && !req.Cancel.IsCancellationRequested && !req.StartNow)
        {
            foreach (var (friend, id) in ids.ToList())
            {
                if (status[friend] != "pending") continue;
                try { status[friend] = await _client.GetInviteStatusAsync(friend, id) ?? "pending"; } catch { }
            }
            report(Lines());
            if (status.Values.Any(v => v == "accepted")) return true;
            if (!status.Values.Any(v => v == "pending")) break;
            try { await Task.Delay(3000, req.Cancel.Token); } catch (OperationCanceledException) { break; }
        }
        if (req.Cancel.IsCancellationRequested) { await EndBroadcastAsync(); return false; }
        if (req.StartNow || status.Values.Any(v => v == "accepted")) return true;
        // Nobody joined: don't leave a dangling broadcast.
        report(new[] { "Nobody accepted the invite." });
        await EndBroadcastAsync();
        await Task.Delay(2000);
        return false;
    }

    private async Task EndBroadcastAsync()
    {
        if (_directParty)
        {
            _directParty = false;
            StreamHostService.EndParty();
            if (_partyOwnsRoom) { _partyOwnsRoom = false; _lfg?.StopHosting(); }
            return;
        }
        bool wasLive = StreamHostService.IsBroadcasting || StreamHostService.IsPublicBroadcast;
        StreamHostService.StopBroadcast();
        StreamHostService.StopPublicBroadcast();
        try { await _client.SetBroadcastAsync(null); } catch { }
        if (wasLive) Views.BroadcastCountdownWindow.Flash("⏹", "Broadcast stopped.", 2500);
    }

    private UserProfile     _profile      = new();
    private List<Game>      _library      = new();
    private List<Achievement> _achievements = new();

    // ── Child view models ──────────────────────────────────────────────────
    public LoginViewModel     LoginVm          { get; }
    public FirstRunViewModel  FirstRunVm       { get; } = new();
    /// <summary>Built-in controller-friendly file/folder explorer used instead of the Windows dialogs.</summary>
    public FolderBrowserViewModel FolderBrowserVm { get; } = new();
    [ObservableProperty] private bool _showFirstRun;
    public DashboardViewModel DashboardVm      { get; }
    public LibraryViewModel   LibraryVm        { get; }
    public StoreViewModel     StoreVm          { get; }
    public ProfileViewModel   ProfileVm        { get; }
    public ProfileViewModel   FriendProfileVm  { get; }
    public FriendsViewModel   FriendsVm        { get; }
    public InboxViewModel     InboxVm          { get; }
    public SettingsViewModel  SettingsVm       { get; }
    public MediaViewModel     MediaVm          { get; }
    public BrowserViewModel   BrowserVm        { get; }
    public DownloadsViewModel DownloadsVm      { get; }
    public GameDetailViewModel DetailVm        { get; }
    private bool _guideBlocking;
    public QuickMenuViewModel  QuickMenuVm     { get; }

    // ── Navigation state ───────────────────────────────────────────────────
    [ObservableProperty] private bool _showLogin         = true;
    [ObservableProperty] private bool _showMain          = false;
    [ObservableProperty] private bool _showDetail        = false;

    // Wii / Switch mini game card shown over the current page; DetailVm is loaded behind it.
    [ObservableProperty] private bool _showGameCard;
    [ObservableProperty] private bool _gameCardShowAll;
    /// <summary>0 = Play, 1 = Info, 2 = Show all (achievement shelf).</summary>
    [ObservableProperty] private int  _gameCardFocus;
    public bool ShowDetailPage => ShowDetail && !ShowGameCard;
    public bool IsGameCardSwitch => string.Equals(SettingsVm.DesignTheme, "Switch", StringComparison.OrdinalIgnoreCase)
                                    && !string.Equals(SettingsVm.GamesTheme, "Wii", StringComparison.OrdinalIgnoreCase);
    public bool GameCardPlayFocused => GameCardFocus == 0;
    public bool GameCardInfoFocused => GameCardFocus == 1;
    public bool GameCardAllFocused  => GameCardFocus == 2;

    partial void OnShowDetailChanged(bool value)
    {
        if (!value) ShowGameCard = false;
        OnPropertyChanged(nameof(ShowDetailPage));
    }
    partial void OnShowGameCardChanged(bool value)
    {
        if (!value) GameCardShowAll = false;
        GameCardFocus = 0;
        GameCardSelectedAchievement = null;
        OnPropertyChanged(nameof(ShowDetailPage));
    }
    partial void OnGameCardFocusChanged(int value)
    {
        var shelf = DetailVm.CardAchievements;
        for (int i = 0; i < shelf.Count; i++) shelf[i].IsCardFocused = value == AchFocusBase + i;
        OnPropertyChanged(nameof(GameCardPlayFocused));
        OnPropertyChanged(nameof(GameCardInfoFocused));
        OnPropertyChanged(nameof(GameCardAllFocused));
    }

    /// <summary>The Wii mini card only appears when Game Info is set to "Wii"; any other choice opens the user's chosen Game Info page.</summary>
    private bool IsCardTheme(string? t) =>
        string.Equals(t, "Switch", StringComparison.OrdinalIgnoreCase) ||
        (string.Equals(t, "Wii", StringComparison.OrdinalIgnoreCase) &&
         string.Equals(SettingsVm.GameInfoTheme, "Wii", StringComparison.OrdinalIgnoreCase));

    /// <summary>Opens a game tile: Switch (and Wii with the Wii Game Info) show the centred mini card, others open the full detail page.</summary>
    private void OpenTileFromDashboard(LocalGameCardVm card) => OpenTile(card, IsCardTheme(SettingsVm.DesignTheme));
    // ── Start-button game menu: a small overlay, separate from Game Info ──────
    public sealed partial class GameMenuItemVm : CommunityToolkit.Mvvm.ComponentModel.ObservableObject
    {
        public string Glyph { get; init; } = "";
        public string Label { get; init; } = "";
        public Action Run { get; init; } = () => { };
        [CommunityToolkit.Mvvm.ComponentModel.ObservableProperty] private bool _isHighlighted;
    }

    public System.Collections.ObjectModel.ObservableCollection<GameMenuItemVm> GameMenuItems { get; } = new();
    [CommunityToolkit.Mvvm.ComponentModel.ObservableProperty] private bool _isGameMenuOpen;
    [CommunityToolkit.Mvvm.ComponentModel.ObservableProperty] private string _gameMenuTitle = "";
    private int _gameMenuIndex;

    private void OpenGameMenu(LocalGameCardVm card)
    {
        // Settings / mods / groups / report live in Game Info, so those entries open it first.
        void ViaDetail(Action<GameDetailViewModel> act)
        {
            OpenDetailFromMyGameCard(card);
            if (ShowDetail) act(DetailVm);
        }

        GameMenuItems.Clear();
        void Add(string glyph, string label, Action run) =>
            GameMenuItems.Add(new GameMenuItemVm { Glyph = glyph, Label = label, Run = run });
        Add("▶", "Play", () => LaunchFromCard(card));
        Add("ℹ", "Game info", () => OpenTileFromLibrary(card));
        Add("⚙", "Game settings", () => ViaDetail(d => d.MenuOpenSettingsCommand.Execute(null)));
        Add("🧩", "Mods", () => ViaDetail(d => d.MenuOpenModsCommand.Execute(null)));
        Add("👥", "Groups & LFG", () => ViaDetail(d => d.MenuOpenLfgCommand.Execute(null)));
        Add("🚩", "Report a problem", () => ViaDetail(d => d.MenuOpenReportCommand.Execute(null)));
        GameMenuTitle = card.Title;
        _gameMenuIndex = 0;
        RefreshGameMenu();
        IsGameMenuOpen = true;
    }

    private void RefreshGameMenu()
    {
        for (int i = 0; i < GameMenuItems.Count; i++) GameMenuItems[i].IsHighlighted = i == _gameMenuIndex;
    }

    public void MoveGameMenu(int delta)
    {
        if (GameMenuItems.Count == 0) return;
        _gameMenuIndex = (_gameMenuIndex + delta + GameMenuItems.Count) % GameMenuItems.Count;
        RefreshGameMenu();
    }

    public void ActivateGameMenu()
    {
        if (_gameMenuIndex < 0 || _gameMenuIndex >= GameMenuItems.Count) return;
        var run = GameMenuItems[_gameMenuIndex].Run;
        IsGameMenuOpen = false;
        run();
    }

    [CommunityToolkit.Mvvm.Input.RelayCommand] public void CloseGameMenu() => IsGameMenuOpen = false;
    [CommunityToolkit.Mvvm.Input.RelayCommand]
    private void ChooseGameMenuItem(GameMenuItemVm? item)
    {
        if (item == null) return;
        _gameMenuIndex = Math.Max(0, GameMenuItems.IndexOf(item));
        ActivateGameMenu();
    }

    private void OpenTileFromLibrary(LocalGameCardVm card)   => OpenTile(card, IsCardTheme(SettingsVm.GamesTheme));

    private void OpenTile(LocalGameCardVm card, bool asCard)
    {
        OpenDetailFromMyGameCard(card);
        if (asCard && ShowDetail)
        {
            OnPropertyChanged(nameof(IsGameCardSwitch));
            ShowGameCard = true;
        }
    }

    [RelayCommand] private void GameCardPlay()
    {
        ShowGameCard = false;
        ShowDetail = false;
        DetailVm.LaunchGameCommand.Execute(null);
    }
    [RelayCommand] private void GameCardInfo() => ShowGameCard = false;
    [RelayCommand] private void GameCardClose() { ShowGameCard = false; ShowDetail = false; }
    [RelayCommand] private void GameCardToggleAll() => GameCardShowAll = !GameCardShowAll;

    public void GameCardActivateFocused()
    {
        switch (GameCardFocus)
        {
            case 0: GameCardPlay(); break;
            case 1: GameCardInfo(); break;
            case 2: GameCardToggleAll(); break;
            default:
                int i = GameCardFocus - AchFocusBase;
                if (i >= 0 && i < DetailVm.CardAchievements.Count) GameCardSelectAchievement(DetailVm.CardAchievements[i]);
                break;
        }
    }

    public void GameCardMove(int dx, int dy)
    {
        int n = GameCardShowAll ? 0 : DetailVm.CardAchievements.Count;
        int f = GameCardFocus;
        bool inShelf = f >= AchFocusBase;
        if (dy > 0)
        {
            if (f < 2 && DetailVm.HasAchievements) GameCardFocus = n > 0 ? AchFocusBase : 2;
        }
        else if (dy < 0)
        {
            if (f >= 2) GameCardFocus = 0;
        }
        else if (dx != 0)
        {
            if (f == 0 && dx > 0) GameCardFocus = 1;
            else if (f == 1 && dx < 0) GameCardFocus = 0;
            else if (inShelf)
            {
                int i = f - AchFocusBase + dx;
                if (i < 0) return;
                GameCardFocus = i >= n ? 2 : AchFocusBase + i;
            }
            else if (f == 2 && dx < 0 && n > 0) GameCardFocus = AchFocusBase + n - 1;
        }
    }

    private const int AchFocusBase = 100;
    [ObservableProperty] private Achievement? _gameCardSelectedAchievement;
    public bool HasGameCardSelectedAchievement => GameCardSelectedAchievement != null;
    partial void OnGameCardSelectedAchievementChanged(Achievement? value) =>
        OnPropertyChanged(nameof(HasGameCardSelectedAchievement));

    [RelayCommand] private void GameCardSelectAchievement(Achievement? a) =>
        GameCardSelectedAchievement = ReferenceEquals(GameCardSelectedAchievement, a) ? null : a;

    /// <summary>B / Escape: collapses the full achievement list first, then closes the card.</summary>
    public void GameCardBack()
    {
        if (GameCardShowAll) GameCardShowAll = false; else GameCardClose();
    }
    [ObservableProperty] private bool _showFriendProfile = false;
    [ObservableProperty] private string _activePage      = "dashboard";
    /// <summary>True when the left nav sidebar overlay is visible.</summary>
    [ObservableProperty] private bool _isNavExpanded     = false;
    /// <summary>True when the Quick Menu overlay (Shift+Ctrl) is visible.</summary>
    [ObservableProperty] private bool _showQuickMenu     = false;
    /// <summary>Username of the friend currently being viewed (shown in the friend-profile overlay).</summary>
    [ObservableProperty] private string _viewingFriendName = "";
    /// <summary>
    /// True when the user is logged in via a locally-cached session because the
    /// server is unreachable.  Drives the Offline/Online mode badge in the UI.
    /// </summary>
    [ObservableProperty] private bool _isOfflineMode = false;

    /// <summary>
    /// Index (0–7) of the currently highlighted nav-sidebar item when the sidebar is open.
    /// Maps 1:1 to the nav order: dashboard=0, library=1, store=2, friends=3,
    /// inbox=4, profile=5, settings=6, media=7.
    /// Updated by Up/Down without immediately navigating — Enter/A confirms.
    /// </summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsNavHighlightDashboard))]
    [NotifyPropertyChangedFor(nameof(IsNavHighlightLibrary))]
    [NotifyPropertyChangedFor(nameof(IsNavHighlightStore))]
    [NotifyPropertyChangedFor(nameof(IsNavHighlightFriends))]
    [NotifyPropertyChangedFor(nameof(IsNavHighlightInbox))]
    [NotifyPropertyChangedFor(nameof(IsNavHighlightProfile))]
    [NotifyPropertyChangedFor(nameof(IsNavHighlightSettings))]
    [NotifyPropertyChangedFor(nameof(IsNavHighlightMedia))]
    [NotifyPropertyChangedFor(nameof(IsNavHighlightMusic))]
    [NotifyPropertyChangedFor(nameof(IsNavHighlightBrowser))]
    [NotifyPropertyChangedFor(nameof(IsNavHighlightDownloads))]
    private int _navHighlightIndex = 0;

    public bool IsNavHighlightDashboard => IsNavExpanded && NavHighlightIndex == 0;
    public bool IsNavHighlightLibrary   => IsNavExpanded && NavHighlightIndex == 1;
    public bool IsNavHighlightStore     => IsNavExpanded && NavHighlightIndex == 2;
    public bool IsNavHighlightFriends   => IsNavExpanded && NavHighlightIndex == 3;
    public bool IsNavHighlightInbox     => IsNavExpanded && NavHighlightIndex == 4;
    public bool IsNavHighlightProfile   => IsNavExpanded && NavHighlightIndex == 5;
    public bool IsNavHighlightSettings  => IsNavExpanded && NavHighlightIndex == 6;
    public bool IsNavHighlightMedia     => IsNavExpanded && NavHighlightIndex == 7;
    public bool IsNavHighlightMusic     => IsNavExpanded && NavHighlightIndex == 8;
    public bool IsNavHighlightBrowser   => IsNavExpanded && NavHighlightIndex == 9;
    public bool IsNavHighlightDownloads => IsNavExpanded && NavHighlightIndex == 10;

    partial void OnIsNavExpandedChanged(bool value)
    {
        // Refresh highlight bindings when nav opens or closes
        OnPropertyChanged(nameof(IsNavHighlightDashboard));
        OnPropertyChanged(nameof(IsNavHighlightLibrary));
        OnPropertyChanged(nameof(IsNavHighlightStore));
        OnPropertyChanged(nameof(IsNavHighlightFriends));
        OnPropertyChanged(nameof(IsNavHighlightInbox));
        OnPropertyChanged(nameof(IsNavHighlightProfile));
        OnPropertyChanged(nameof(IsNavHighlightSettings));
        OnPropertyChanged(nameof(IsNavHighlightMedia));
        OnPropertyChanged(nameof(IsNavHighlightMusic));
        OnPropertyChanged(nameof(IsNavHighlightBrowser));
        OnPropertyChanged(nameof(IsNavHighlightDownloads));
        RefreshBrowserSuspend();
    }

    public bool IsHome        => ActivePage == "dashboard";
    /// <summary>Every dashboard fits the viewport exactly, so the page scroll bar is hidden there.</summary>
    public Avalonia.Controls.Primitives.ScrollBarVisibility PageVerticalScrollBar =>
        IsHome
            ? Avalonia.Controls.Primitives.ScrollBarVisibility.Disabled
            : Avalonia.Controls.Primitives.ScrollBarVisibility.Auto;
    public bool IsLibrary     => ActivePage == "library";
    public bool IsStore       => ActivePage == "store";
    public bool IsProfile     => ActivePage == "profile";
    public bool IsFriends     => ActivePage == "friends";
    public bool IsSettings    => ActivePage == "settings";
    /// <summary>True when the Inbox page is active.</summary>
    public bool IsInbox       => ActivePage == "inbox";
    /// <summary>True when the Media page is active.</summary>
    public bool IsMedia       => ActivePage == "media";
    /// <summary>True when the Music page is active (a separate page from Movies &amp; TV that shares the media player).</summary>
    public bool IsMusic       => ActivePage == "music";
    public bool IsMediaOrMusic => IsMedia || IsMusic;
    public bool IsBrowser     => ActivePage == "browser";
    public bool IsDownloads   => ActivePage == "downloads";

    /// <summary>The native web view paints above every Avalonia control, so it is hidden whenever an overlay is open.</summary>
    private void RefreshBrowserSuspend()
    {
        if (BrowserVm == null) return;
        // The overlay window shows the browser over a running game, independent of the launcher's own page / menus.
        BrowserVm.IsActive = IsBrowserOverlay || (ActivePage == "browser" && !ShowDetail && !ShowQuickMenu && !IsNavExpanded);
        BrowserVm.SuspendWebView = !IsBrowserOverlay && (IsNavExpanded || ShowQuickMenu || ShowDetail || (DownloadsVm?.IsPromptOpen ?? false));
    }

    /// <summary>True while the browser is shown in the always-on-top overlay window above a running game.</summary>
    [ObservableProperty] private bool _isBrowserOverlay;
    /// <summary>Raised to show (true) or hide (false) the browser overlay window.</summary>
    public Action<bool>? BrowserOverlayRequested { get; set; }
    partial void OnIsBrowserOverlayChanged(bool value) => RefreshBrowserSuspend();
    /// <summary>True when the Friends or Inbox page is active (both show FriendsView).</summary>
    public bool IsFriendsOrInbox => ActivePage == "friends" || ActivePage == "inbox";

    partial void OnActivePageChanged(string value)
    {
        OnPropertyChanged(nameof(IsHome));
        OnPropertyChanged(nameof(PageVerticalScrollBar));
        OnPropertyChanged(nameof(IsLibrary));
        OnPropertyChanged(nameof(IsStore));
        OnPropertyChanged(nameof(IsProfile));
        OnPropertyChanged(nameof(IsFriends));
        OnPropertyChanged(nameof(IsSettings));
        OnPropertyChanged(nameof(IsInbox));
        OnPropertyChanged(nameof(IsMedia));
        OnPropertyChanged(nameof(IsMusic));
        OnPropertyChanged(nameof(IsMediaOrMusic));
        OnPropertyChanged(nameof(IsFriendsOrInbox));
        OnPropertyChanged(nameof(IsBrowser));
        OnPropertyChanged(nameof(IsDownloads));
        RefreshBrowserSuspend();
    }

    /// <summary>Builds the hosted watch.html link for a watch-party invite or live broadcast.</summary>
    private static string BuildWatchUrl(GameInvite invite)
    {
        var web = Services.AppSettingsService.Load().WebAppUrl;
        if (string.IsNullOrWhiteSpace(web)) web = new Models.AppSettings().WebAppUrl;
        var q = $"relay={Uri.EscapeDataString(invite.RelayUrl ?? "")}&room={Uri.EscapeDataString(invite.RoomId ?? "")}" +
                $"&title={Uri.EscapeDataString(invite.GameName)}&type={Uri.EscapeDataString(invite.MediaType ?? "")}" +
                $"&season={Uri.EscapeDataString(invite.Season ?? "")}&episode={Uri.EscapeDataString(invite.Episode ?? "")}";
        return web.TrimEnd('/') + "/watch.html?" + q;
    }

    private static string? BuildOnlineGameInviteUrl(GameInvite invite)
    {
        string? path = invite.Game?.ToLowerInvariant() switch
        {
            "starfall-trail" => "starfall-trail.html",
            "snake-plus" => "games/snake-plus/index.html",
            "quizy" => "games/quizy/index.html",
            _ => null,
        };
        if (path == null || string.IsNullOrWhiteSpace(invite.RoomId)) return null;

        var web = Services.AppSettingsService.Load().WebAppUrl;
        if (string.IsNullOrWhiteSpace(web)) web = new Models.AppSettings().WebAppUrl;
        var query = $"join={Uri.EscapeDataString(invite.From)}&room={Uri.EscapeDataString(invite.RoomId)}";
        return web.TrimEnd('/') + "/" + path + "?" + query;
    }

    private async Task TryLaunchAcceptedInvite(GameInvite invite)
    {
        if (invite == null || string.IsNullOrWhiteSpace(invite.GameName))
            return;

        if (invite.IsP2pLan && (_lfg == null || !await _lfg.WaitForDirectHostAsync(TimeSpan.FromSeconds(30))))
            throw new InvalidOperationException("The virtual LAN could not reach the host. Check the network and ask for another invitation.");

        if (invite.IsWatchParty)
        {
            try
            {
                string url = invite.StreamPort != null && !string.IsNullOrEmpty(_lfg?.JoinedEndpoint)
                    ? $"http://{_lfg!.JoinedEndpoint.Split(':')[0]}:{invite.StreamPort}/?pin={Uri.EscapeDataString(invite.StreamPin ?? "")}"
                    : BuildWatchUrl(invite);
                // Open inside the launcher's own browser instead of the system browser.
                Avalonia.Threading.Dispatcher.UIThread.Post(() => OpenBrowserForGame(null, null, url));
            }
            catch (Exception ex) { DevLogService.Log("[WatchParty] Could not open viewer: " + ex.Message); }
            return;
        }

        string? onlineUrl = BuildOnlineGameInviteUrl(invite);
        if (onlineUrl != null)
        {
            Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                OpenBrowserForGame(invite.Platform, invite.GameName, onlineUrl));
            return;
        }

        string invitePlatform = string.IsNullOrWhiteSpace(invite.Platform) ? "PC" : invite.Platform;
        string targetPlatform = PlatformHelper.NormalizePlatform(invitePlatform);
        string targetTitleKey = PlatformHelper.NormalizeTitleForComparison(invite.GameName);

        var card = GetDashboardCards().FirstOrDefault(c =>
        {
            string cardPlatform = PlatformHelper.NormalizePlatform(c.Platform);
            string cardTitle = string.IsNullOrWhiteSpace(c.EffectiveTitle) ? c.Title : c.EffectiveTitle;
            return string.Equals(cardPlatform, targetPlatform, StringComparison.OrdinalIgnoreCase) &&
                   string.Equals(
                       PlatformHelper.NormalizeTitleForComparison(cardTitle),
                       targetTitleKey,
                       StringComparison.OrdinalIgnoreCase);
        });

        if (card == null)
        {
            // Game is not installed — inform the user and navigate to the store
            string connInfo = string.IsNullOrWhiteSpace(invite.ConnectionType)
                ? ""
                : $" via {invite.ConnectionType}";
            NotificationService.ShowDeveloperNotification(
                $"Please install {invite.GameName} first",
                $"Invited by {invite.From} to play {invite.GameName} ({invite.Platform}){connInfo}");

            // Pre-populate the store search so the user can find the game quickly
            StoreVm.SearchText = invite.GameName;
            Navigate("store");
            return;
        }

        // Game found — notify the user about the connection method then launch
        if (!string.IsNullOrWhiteSpace(invite.ConnectionType))
        {
            NotificationService.ShowDeveloperNotification(
                $"Joining {invite.From}'s game",
                $"{invite.GameName} · {invite.Platform} · {invite.ConnectionType}");
        }

        LaunchFromCard(card);
    }

    public MainViewModel()
    {
        _client       = new GameOsClient();
        _sessionCache = new SessionCacheService();
        Services.DatabaseContributionQueue.Start();
        Services.AutoUpdateService.UpdateFound += (link, _) =>
            Services.NotificationService.ShowDownloadNotification("Update found", $"{link.Game}: {link.Name} – download queued");
        Services.AutoUpdateService.UpdateAvailable += (link, _) =>
            Services.NotificationService.ShowDownloadNotification("Update available", $"{link.Game}: {link.Name} – open the saved link to download it");
        Services.AutoUpdateService.ManualUpdateNeeded += (link, _) =>
            Services.NotificationService.ShowDownloadNotification("Update available", $"{link.Game}: {link.Name} – open it in the browser and use “Auto-find download link”");
        Services.AutoUpdateService.Start();

        LoginVm        = new LoginViewModel(_client, _sessionCache, _offlineCache);
        DashboardVm    = new DashboardViewModel();
        LibraryVm      = new LibraryViewModel();
        StoreVm        = new StoreViewModel();
        ProfileVm      = new ProfileViewModel();
        FriendProfileVm= new ProfileViewModel();
        FriendsVm      = new FriendsViewModel();
        InboxVm        = new InboxViewModel();
        SettingsVm     = new SettingsViewModel();
        FirstRunVm.BrowseFolderRequested = cb => FolderBrowserVm.Open("Select your emulators folder", true, null, cb);
        SettingsVm.BrowseFolderRequested = cb => FolderBrowserVm.Open("Select folder or drive", true, null, cb);
        SettingsVm.BrowseRequested = row => FolderBrowserVm.Open($"Select emulator for {row.Platform}", false,
            new[] { ".exe", ".bat", ".sh", ".AppImage" }, p => row.EmulatorPath = p, allowAllFiles: true);
        SettingsVm.BrowseSaveDataRequested = row => FolderBrowserVm.Open($"Save data folder for {row.Platform} ({row.EmulatorName})", true, null, p => row.SaveDataPath = p);
        SettingsVm.BrowseIntroVideoRequested = () => FolderBrowserVm.Open("Select intro video", false,
            new[] { ".mp4", ".webm", ".avi", ".mkv", ".mov" }, p => SettingsVm.IntroVideoPath = p, allowAllFiles: true);
        SettingsVm.BrowseStartupAppRequested = row => FolderBrowserVm.Open($"Select app for {row.Label}", false,
            new[] { ".exe", ".bat", ".cmd", ".sh", ".ps1", ".AppImage" }, p => row.Path = p, allowAllFiles: true);
        SettingsVm.BrowseNewStartupAppRequested = () => FolderBrowserVm.Open("Select executable or script", false,
            new[] { ".exe", ".bat", ".cmd", ".sh", ".ps1", ".AppImage" }, p => SettingsVm.NewStartupAppPath = p, allowAllFiles: true);
        MediaVm        = new MediaViewModel();
        BrowserVm      = new BrowserViewModel();
        DownloadsVm    = new DownloadsViewModel();
        BrowserVm.Downloads = DownloadsVm;
        BrowserVm.ExitRequested += () => Navigate("dashboard");
        BrowserVm.ReturnToGameRequested += () =>
        {
            if (IsBrowserOverlay)
            {
                IsBrowserOverlay = false;
                BrowserOverlayRequested?.Invoke(false);
                DetailVm.ResumeGameWindow();
                return;
            }
            Navigate("dashboard");
            DetailVm.ResumeGameWindow();
            MinimizeWindowRequested?.Invoke();
        };
        BrowserVm.OpenDownloadsRequested += () => Navigate("downloads");
        DownloadsVm.ResolveGame = (url, referer) =>
        {
            var link = Services.GameLinksService.FindByUrl(referer) ?? Services.GameLinksService.FindByUrl(url);
            if (link != null) return (link.Platform, link.Game);
            return BrowserVm.HasContext ? (BrowserVm.ContextPlatform, BrowserVm.ContextGame) : null;
        };
        BrowserVm.DownloadRequested += (url, referer, cookie) => DownloadsVm.BeginDownload(url, referer, cookie);
        DownloadsVm.PropertyChanged += (_, e) => { if (e.PropertyName == nameof(DownloadsViewModel.IsPromptOpen)) RefreshBrowserSuspend(); };
        PropertyChanged += (_, e) => { if (e.PropertyName is nameof(ShowQuickMenu) or nameof(ShowDetail)) RefreshBrowserSuspend();
            if (e.PropertyName == nameof(ShowQuickMenu) && (ShowQuickMenu || DetailVm.IsGameRunning || _guideBlocking))
            {
                _guideBlocking = ShowQuickMenu && DetailVm.IsGameRunning;
                // The guide overlay takes input back from the game, so its navigation sounds are allowed.
                Services.NavSoundService.GameHasInput = DetailVm.IsGameRunning && !ShowQuickMenu;
                Services.SplitScreenControlService.GuideOpen(_guideBlocking);
            }
        };
        DetailVm       = new GameDetailViewModel();
        QuickMenuVm    = new QuickMenuViewModel();

        // Give the detail VM access to the per-system metadata cache so it can
        // load achievement JSON from disk instead of re-downloading every time.
        DetailVm.CacheService = _metadataCache;
        _lfg = new LfgService(_client);
        if (OperatingSystem.IsWindows()) _ = Task.Run(VirtualNetworkService.Standby.Enable);
        DetailVm.Lfg = _lfg;

        DetailVm.OnClose = () => ShowDetail = false;
        DetailVm.OnLocalCoverChanged = (platform, title, url) =>
        {
            var card = LibraryVm.FindMyGameCard(title, platform);
            if (card != null) card.CoverUrl = url;
            foreach (var recent in DashboardVm.RecentLocalGames.Where(c =>
                string.Equals(c.Platform, platform, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(c.Title, title, StringComparison.OrdinalIgnoreCase)))
                recent.CoverUrl = url;
        };

        // Wire Quick Menu callbacks
        QuickMenuVm.OnDismiss  = () => ShowQuickMenu = false;
        QuickMenuVm.OnAcceptNotification  = AcceptQuickNotificationAsync;
        QuickMenuVm.OnDeclineNotification = DeclineQuickNotificationAsync;
        QuickMenuVm.OnExitGame = () =>
        {
            // Forward to DetailVm to kill the running game process
            if (DetailVm.IsGameRunning)
                DetailVm.ForceExitGame();
        };
        QuickMenuVm.OnViewFriendProfile = OpenFriendProfile;
        QuickMenuVm.OnLoadConversation = async friendUsername =>
            await _client.GetMessagesAsync(friendUsername);
        QuickMenuVm.OnSendMessage = async (friendUsername, text) =>
        {
            await _client.SendMessageAsync(friendUsername, text);
            return true;
        };
        QuickMenuVm.OnInviteFriend = async (friendUsername, gameName, platform, connectionType) =>
        {
            await SendGameRoomInviteAsync(friendUsername, gameName, platform, connectionType);
            return true;
        };
        QuickMenuVm.OnStartBroadcast = async () =>
        {
            if (_broadcastStarting || Services.StreamHostService.IsBroadcasting || Services.StreamHostService.IsPublicBroadcast) return;
            _broadcastStarting = true;
            try
            {
                if (!await Views.BroadcastCountdownWindow.RunCountdownAsync(5, () => false)) return;
                var ok = await BeginBroadcastAsync(string.IsNullOrEmpty(QuickMenuVm.CurrentGameTitle) ? "Live on Game OS" : QuickMenuVm.CurrentGameTitle);
                if (ok) Views.BroadcastCountdownWindow.Flash("🔴 LIVE", "You're broadcasting. Open Quick Menu → Stop Streaming to end.", 3500);
                else
                {
                    QuickMenuVm.InviteStatusMessage = _broadcastError;
                    Views.BroadcastCountdownWindow.Flash("⚠", _broadcastError, 6000);
                }
            }
            finally { _broadcastStarting = false; }
        };
        QuickMenuVm.OnStopBroadcast = EndBroadcastAsync;
        MediaVm.PartyFriendsProvider = () =>
            FriendsVm.OnlineFriends.Concat(FriendsVm.OfflineFriends).Select(f => f.Username).ToList();
        MediaVm.StartWatchParty = RunWatchPartyAsync;
        MediaVm.EndWatchParty = () => _ = EndBroadcastAsync();
        StreamHostService.BroadcastEnded += () => _ = _client.SetBroadcastAsync(null);
        QuickMenuVm.OnSendFriendRequest = async username =>
        {
            await _client.SendFriendRequestAsync(username);
            return true;
        };
        QuickMenuVm.OnNavigatePage = page =>
        {
            if (string.IsNullOrWhiteSpace(page)) return;
            Navigate(page);
        };
        QuickMenuVm.OnLaunchRecentGame = card =>
        {
            if (card == null) return;
            LaunchFromCard(card);
        };
        QuickMenuVm.SettingsVm = SettingsVm;
        SettingsVm.OpenInBrowserAction = url => OpenBrowserForGame(null, null, url);
        SettingsVm.LoadStoreAccounts();
        Services.StoreAccountsService.Captured += () =>
        {
            Avalonia.Threading.Dispatcher.UIThread.Post(SettingsVm.LoadStoreAccounts,
                Avalonia.Threading.DispatcherPriority.Background);
            // A store login was just captured: pull its library into Games.
            _ = Task.Run(async () => { try { await Services.StoreLibraryFetcher.SyncAllAsync(); } catch { } });
        };
        Services.OwnedStoreGamesService.Changed += () => Task.Run(MergeOwnedStoreGames);
        QuickMenuVm.OnOpenBrowser = () => OpenBrowserForGame(QuickMenuVm.CurrentGamePlatform, QuickMenuVm.CurrentGameTitle, null, QuickMenuVm.IsPlayingGame);
        QuickMenuVm.OnOpenUrl = (platform, game, url) => OpenBrowserForGame(platform, game, url, QuickMenuVm.IsPlayingGame);
        DetailVm.OnOpenBrowserForGame = (platform, title) => OpenBrowserForGame(platform, title);
        DetailVm.OnPickExophaseInBrowser = (platform, title, onPicked) =>
        {
            string back = ActivePage;
            BrowserVm.ExophasePickActive = true;
            BrowserVm.ExophasePicked = async (url, list) =>
            {
                string status = await onPicked(url, list);
                Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                {
                    Navigate(back == "browser" ? "dashboard" : back);
                    ShowDetail = true;
                });
                return status;
            };
            OpenBrowserForGame(platform, title, "https://www.exophase.com/games/?q=" + Uri.EscapeDataString(title));
            BrowserVm.StatusText = "Find the game on Exophase, open it, then press the menu button and choose “Use this Exophase page”.";
        };
        DetailVm.OnOpenUrlInBrowser = (platform, title, url) => OpenBrowserForGame(platform, title, url);
        DetailVm.GetFriendsForShare = () => _client.GetFriendsAsync();
        DetailVm.SendHiddenMessage = (friend, text) => _client.SendMessageAsync(friend, text);
        DetailVm.StartPlayTogether = RunWatchPartyAsync;
        DetailVm.EndPlayTogether = () => _ = EndBroadcastAsync();
        QuickMenuVm.OnSignOut = () => SignOutCommand.Execute(null);
        QuickMenuVm.OnSwitchAccount = () => SwitchAccountCommand.Execute(null);
        QuickMenuVm.OnExitApplication = () => ExitAppCommand.Execute(null);
        QuickMenuVm.OnRequestLauncherForeground = () => BringToForegroundRequested?.Invoke();
        // Controls the launcher's own player when something is playing there, otherwise falls back to the OS media keys.
        QuickMenuVm.OnMediaPrevious = () => { if (MediaVm.HasActivePlayback) MediaVm.TransportStep(-1); else SendMediaPrevious(); };
        QuickMenuVm.OnMediaPlayPause = () => { if (MediaVm.HasActivePlayback) MediaVm.TransportPlayPause(); else SendMediaPlayPause(); };
        QuickMenuVm.OnMediaNext = () => { if (MediaVm.HasActivePlayback) MediaVm.TransportStep(1); else SendMediaNext(); };
        QuickMenuVm.OnMediaSeekBack = () => MediaVm.TransportSeek(-1);
        QuickMenuVm.OnMediaSeekForward = () => MediaVm.TransportSeek(1);
        QuickMenuVm.OnMediaVolumeStep = d => MediaVm.AdjustVolume(d);
        QuickMenuVm.MediaVolumeProvider = () => MediaVm.Volume;
        QuickMenuVm.OnMediaFullScreen = () =>
        {
            Navigate(MediaVm.IsVlcPlayerOpen ? "media" : "music");
            if (!MediaVm.IsVlcPlayerOpen) MediaVm.OpenNowPlayingFullScreenCommand.Execute(null);
        };
        QuickMenuVm.OnOpenMusicPage = () => Navigate("music");
        QuickMenuVm.IsVideoPlayerOpen = () => MediaVm.IsVlcPlayerOpen;
        QuickMenuVm.OnMediaTogglePip = () => { Navigate("media"); MediaVm.TogglePip(); };
        QuickMenuVm.OnMediaToggleWindowFullscreen = () => { Navigate("media"); MediaVm.ToggleWindowFullscreen(); };
        QuickMenuVm.OnMediaClosePlayer = () => MediaVm.ClosePlayer();
        QuickMenuVm.MediaStatusProvider = () =>
            MediaVm.IsVlcPlayerOpen ? $"{(MediaVm.IsVideoPlaying ? "▶" : "⏸")} {MediaVm.VlcMediaPath}  {MediaVm.VideoPositionLabel} / {MediaVm.VideoDurationLabel}"
            : MediaVm.HasNowPlaying ? $"{MediaVm.PlayPauseGlyph} {MediaVm.NowPlayingTitle}  {MediaVm.PositionLabel} / {MediaVm.DurationLabel}"
            : null;

        // Wire Settings → SyncNow so the Resync button triggers TryRefreshUserDataAsync
        SettingsVm.SyncNowAction = RequestManualSyncAsync;
        SettingsVm.ActivateAccountAction = ActivateLocalAccountAsync;

        // Wire Settings → update prompt so the auto-update can show a dialog from the UI.
        SettingsVm.GetCurrentUsernameAction = () => _profile?.Username ?? "";
        SettingsVm.ShowUpdatePromptAction = tag => ShowUpdateAvailableDialogAsync(tag);

        // Wire playtime tracking: when a game is launched from the detail view,
        // pass the process to the PlaytimeService to record the session on a
        // background thread so the UI never blocks, then immediately refresh the
        // dashboard so "Continue Playing" shows the game.
        DetailVm.OnRequestPlaytimeTracking = (proc, title, platform) =>
        {
            var settings = Services.AppSettingsService.Load();

            // ── Game-start toast notification ───────────────────────────────
            Services.NotificationService.ShowGameSessionStartedNotification(title);
            NotifyLaunchIntegrations(settings);

            // ── Game-start broadcast ────────────────────────────────────────
            if (settings.BroadcastGameStart)
            {
                _ = Task.Run(async () =>
                {
                    try { await _client.UpdatePresenceAsync(title).ConfigureAwait(false); }
                    catch { }
                });
            }

            // ── Window minimize ─────────────────────────────────────────────
            if (settings.MinimizeOnGameLaunch)
                Avalonia.Threading.Dispatcher.UIThread.Post(() => MinimizeWindowRequested?.Invoke(),
                Avalonia.Threading.DispatcherPriority.Background);

            // ── Playtime tracking ───────────────────────────────────────────
            // Run TrackProcess on the thread pool — it sets up event handlers and
            // timers but never blocks, and keeping it off the UI thread ensures the
            // launcher stays responsive even if many games are tracked simultaneously.
            if (settings.TrackFolderProcesses && proc != null)
            {
                // Determine the game's installation folder for mod-client tracking.
                string? gameFolder = null;
                try
                {
                    if (!proc.HasExited)
                    {
                        string? exe = proc.MainModule?.FileName;
                        if (!string.IsNullOrEmpty(exe))
                            gameFolder = System.IO.Path.GetDirectoryName(exe);
                    }
                }
                catch { /* MainModule may not be accessible */ }

                if (!string.IsNullOrEmpty(gameFolder))
                {
                    _ = Task.Run(() => _playtimeSvc.TrackProcessWithFolderWatch(
                        proc, title, platform, gameFolder, _library));
                }
                else
                {
                    _ = Task.Run(() => _playtimeSvc.TrackProcess(proc, title, platform, _library));
                }
            }
            else
            {
                if (proc != null)
                    _ = Task.Run(() => _playtimeSvc.TrackProcess(proc, title, platform, _library));
            }

            // Refresh dashboard immediately so the game appears in "Continue Playing"
            RefreshDashboardLocalGames();

            if (proc != null && !string.IsNullOrWhiteSpace(DetailVm.ExophaseUrl))
            {
                StartExophasePollingForSession(
                    proc,
                    title,
                    platform,
                    DetailVm.ExophaseUrl!,
                    DetailVm.CurrentTitleId);
            }
        };
        DetailVm.OnRequestPlaytimeTrackingFallback = (launchTarget, title, platform, baselinePids) =>
        {
            var settings = Services.AppSettingsService.Load();
            Services.NotificationService.ShowGameSessionStartedNotification(title);
            NotifyLaunchIntegrations(settings);

            if (settings.BroadcastGameStart)
            {
                _ = Task.Run(async () =>
                {
                    try { await _client.UpdatePresenceAsync(title).ConfigureAwait(false); }
                    catch { }
                });
            }

            if (settings.MinimizeOnGameLaunch)
                Avalonia.Threading.Dispatcher.UIThread.Post(() => MinimizeWindowRequested?.Invoke(),
                Avalonia.Threading.DispatcherPriority.Background);

            _playtimeSvc.TrackProcessFromLaunchSnapshot(
                title,
                platform,
                launchTarget,
                baselinePids,
                _library);
            RefreshDashboardLocalGames();

            if (!string.IsNullOrWhiteSpace(DetailVm.ExophaseUrl))
            {
                _ = Task.Run(() => RequestManualExophaseSyncAsync(
                    DetailVm.ExophaseUrl!,
                    platform,
                    title,
                    DetailVm.CurrentTitleId));
            }
        };
        DetailVm.OnRequestManualExophaseSyncAsync = RequestManualExophaseSyncAsync;

        // Wire Xenia (Xbox 360) achievement unlock: persist newly-unlocked achievements
        // to the cloud so they don't re-fire toast notifications on the next session.
        DetailVm.OnRequestAchievementUnlockAsync = async (platform, gameTitle, achievementId, achievementName, iconUrl) =>
        {
            string queuedUnlockedAt = DateTime.UtcNow.ToString("o");

            // Resolve the canonical library entry for this game.  When the detail view
            // has enriched the title (e.g. "Deadpool" → "Deadpool™") the title-based
            // look-up below can fail, causing the unlock to be stored under the enriched
            // title while the library entry retains the local folder name.  That mismatch
            // then makes MergeAchievementsIntoLibrary drop the achievement on every sync.
            // Fix: prefer a SteamAppId-based match for PC games so we always find the
            // right entry and can normalise gameTitle to the library's canonical title.
            var libEntry = _library.FirstOrDefault(g =>
                string.Equals(g.Platform, platform, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(g.Title, gameTitle, StringComparison.OrdinalIgnoreCase));

            if (libEntry == null &&
                string.Equals(platform, "PC", StringComparison.OrdinalIgnoreCase) &&
                DetailVm.CurrentSteamAppId > 0)
            {
                libEntry = _library.FirstOrDefault(g =>
                    string.Equals(g.Platform, "PC", StringComparison.OrdinalIgnoreCase) &&
                    g.SteamAppId == DetailVm.CurrentSteamAppId);
            }

            // Use the library entry's title as the canonical game title so that
            // _achievements and cloud saves always use the same key as _library.
            string canonicalTitle = libEntry?.Title ?? gameTitle;

            string? queuedTitleId = libEntry?.TitleId
                ?? _library.FirstOrDefault(g =>
                    string.Equals(g.Platform, platform, StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(g.Title, gameTitle, StringComparison.OrdinalIgnoreCase))
                    ?.TitleId;
            string queuedAchievementId = string.IsNullOrWhiteSpace(achievementId) ? achievementName : achievementId;

            try
            {
                bool MatchesAchievement(Models.Achievement a) =>
                    string.Equals(a.Platform, platform, StringComparison.OrdinalIgnoreCase) &&
                    (string.Equals(a.GameTitle, canonicalTitle, StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(a.GameTitle, gameTitle, StringComparison.OrdinalIgnoreCase)) &&
                    (
                        (!string.IsNullOrEmpty(a.AchievementId) &&
                         !string.IsNullOrEmpty(achievementId) &&
                         string.Equals(a.AchievementId, achievementId, StringComparison.OrdinalIgnoreCase)) ||
                        string.Equals(a.Name, achievementName, StringComparison.OrdinalIgnoreCase)
                    );

                var existing = _achievements.FirstOrDefault(MatchesAchievement);
                if (existing != null && !string.IsNullOrEmpty(existing.UnlockedAt))
                    return;

                string unlockedAt = queuedUnlockedAt;

                if (existing != null)
                {
                    existing.AchievementId = queuedAchievementId;
                    existing.Name          = achievementName;
                    existing.IconUrl       = iconUrl;
                    existing.UnlockedAt    = unlockedAt;
                    // Normalise GameTitle to canonical so subsequent merges can find it.
                    existing.GameTitle     = canonicalTitle;
                }
                else
                {
                    _achievements.Add(new Models.Achievement
                    {
                        Platform      = platform,
                        GameTitle     = canonicalTitle,
                        AchievementId = queuedAchievementId,
                        Name          = achievementName,
                        IconUrl       = iconUrl,
                        UnlockedAt    = unlockedAt,
                    });
                }
                if (libEntry != null)
                {
                    libEntry.GameAchievements ??= new List<Achievement>();
                    var libAch = libEntry.GameAchievements.FirstOrDefault(a =>
                        (!string.IsNullOrEmpty(a.AchievementId) &&
                         string.Equals(a.AchievementId, queuedAchievementId, StringComparison.OrdinalIgnoreCase)) ||
                        string.Equals(a.Name, achievementName, StringComparison.OrdinalIgnoreCase));
                    if (libAch != null)
                    {
                        libAch.AchievementId = queuedAchievementId;
                        libAch.Name          = achievementName;
                        libAch.IconUrl       = iconUrl;
                        libAch.UnlockedAt    = unlockedAt;
                    }
                    else
                    {
                        libEntry.GameAchievements.Add(new Models.Achievement
                        {
                            Platform      = platform,
                            GameTitle     = canonicalTitle,
                            AchievementId = queuedAchievementId,
                            Name          = achievementName,
                            IconUrl       = iconUrl,
                            UnlockedAt    = unlockedAt,
                        });
                    }

                    if (libEntry.GameAchievements.Count > libEntry.TotalAchievements)
                        libEntry.TotalAchievements = libEntry.GameAchievements.Count;
                }

                MarkUnlockInCachedTemplate(platform, libEntry?.SteamAppId, libEntry?.TitleId ?? queuedTitleId,
                    canonicalTitle,
                    new Models.Achievement { AchievementId = queuedAchievementId, Name = achievementName, UnlockedAt = unlockedAt });

                if (!string.IsNullOrEmpty(_profile?.Username))
                    _offlineCache.Save(_profile.Username, _profile, _library, _achievements);

                _ = RefreshMyGamesAchievementLabelsAsync();

                string? titleId = queuedTitleId;

                bool online = await _client.CheckHealthAsync().ConfigureAwait(false);
                if (!online)
                {
                    if (!string.IsNullOrEmpty(_profile?.Username))
                    {
                        _pendingChanges.EnqueueAchievementUnlock(
                            _profile.Username,
                            platform,
                            canonicalTitle,
                            queuedTitleId,
                            queuedAchievementId,
                            achievementName,
                            null,
                            iconUrl,
                            queuedUnlockedAt);
                    }
                    return;
                }

                await _client.LogAchievementUnlockAsync(
                    platform, canonicalTitle, titleId,
                    achievementName, iconUrl)
                    .ConfigureAwait(false);

                await _client.SaveAchievementAsync(
                    platform,
                    canonicalTitle,
                    queuedTitleId,
                    queuedAchievementId,
                    achievementName,
                    null,
                    queuedUnlockedAt)
                    .ConfigureAwait(false);
                _ = _client.WriteSyncSignalAsync();
            }
            catch
            {
                if (!string.IsNullOrEmpty(_profile?.Username))
                {
                    _pendingChanges.EnqueueAchievementUnlock(
                        _profile.Username,
                        platform,
                        canonicalTitle,
                        queuedTitleId,
                        queuedAchievementId,
                        achievementName,
                        null,
                        iconUrl,
                        queuedUnlockedAt);
                }
                /* best-effort — toast already shown, cloud sync is non-fatal */
            }
        };

        // Wire achievement total notification: once the full achievement template is loaded
        // for any game (detail view opened, network or cache), update the library card's
        // denominator so "3 / 3" becomes "3 / 98".
        DetailVm.OnAchievementTotalLoaded = (platform, title, total) =>
        {
            if (total <= 0) return;

            // Update TotalAchievements on the matching cloud library game
            var libEntry = _library.FirstOrDefault(g =>
                string.Equals(g.Platform, platform, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(g.Title, title, StringComparison.OrdinalIgnoreCase));
            if (libEntry != null && libEntry.TotalAchievements != total)
            {
                libEntry.TotalAchievements = total;
                SetCachedAchievementTotal(platform, libEntry.TitleId, title, total);
                // Refresh the card's achievement label now that we have the correct denominator
                var card = LibraryVm.FindMyGameCard(title, platform);
                if (card?.SourceCloudGame != null)
                    card.AchievementLabel = card.SourceCloudGame.AchievementCountLabel;
            }
        };

        // Wire per-game cloud folder write for ROM-based platforms (Xbox 360, Switch, PS4 …).
        // Called after FetchAndDisplayAchievementsAsync loads the full achievement template so
        // the private repo gets Achievements/{platform}/{titleKey}/achievements.json just like
        // Steam-synced PC games do.  A local cache file guards against redundant cloud writes.
        DetailVm.OnFullAchievementListReadyAsync = async (platform, titleKey, gameTitle, achievements) =>
        {
            try
            {
                string localPath = GetLocalPerGameAchievementsPath(
                    _profile?.Username ?? "", platform, titleKey);
                bool localExists = File.Exists(localPath);
                int localUnlockedCount = localExists ? CountLocalUnlockedAchievements(localPath) : 0;
                int nowUnlocked = achievements.Count(a => a.IsUnlocked);

                // Skip if nothing has changed since the last write.
                if (localExists && nowUnlocked <= localUnlockedCount) return;

                // Always persist to the local JSON first so the unlock is never lost
                // if the cloud save fails (e.g. offline or network error).
                WriteLocalPerGameAchievements(localPath, achievements.ToList());

                await _client.SaveFullGameAchievementsAsync(
                    platform, titleKey, gameTitle, achievements).ConfigureAwait(false);

                DevLogService.Log(
                    $"[PerGameAch] Wrote {achievements.Count} achievements " +
                    $"({nowUnlocked} unlocked) for '{gameTitle}' ({platform}) locally and to cloud.");
            }
            catch { /* best-effort */ }
        };

        // Keep libEntry.GameAchievements in sync with the template-matched unlock list.
        // Fired by FetchAndDisplayAchievementsAsync after every merge so that the next
        // visit to game info preloads the correct, fully-resolved achievement set even
        // when the enriched title (e.g. "Deadpool™") differs from the library title
        // (e.g. "Deadpool").  Uses SteamAppId as a fallback key for PC games.
        DetailVm.OnAchievementsMergedAsync = (platform, gameTitle, unlockedAchs) =>
        {
            if (unlockedAchs.Count == 0)
                return System.Threading.Tasks.Task.CompletedTask;

            // Resolve libEntry: prefer title match, fall back to SteamAppId for PC games.
            var libEntry = _library.FirstOrDefault(g =>
                string.Equals(g.Platform, platform, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(g.Title, gameTitle, StringComparison.OrdinalIgnoreCase));

            if (libEntry == null &&
                string.Equals(platform, "PC", StringComparison.OrdinalIgnoreCase) &&
                DetailVm.CurrentSteamAppId > 0)
            {
                libEntry = _library.FirstOrDefault(g =>
                    string.Equals(g.Platform, "PC", StringComparison.OrdinalIgnoreCase) &&
                    g.SteamAppId == DetailVm.CurrentSteamAppId);
            }

            if (libEntry == null)
                return System.Threading.Tasks.Task.CompletedTask;

            libEntry.GameAchievements ??= new List<Achievement>();
            foreach (var ach in unlockedAchs)
            {
                var existing = libEntry.GameAchievements.FirstOrDefault(a =>
                    (!string.IsNullOrEmpty(a.AchievementId) && !string.IsNullOrEmpty(ach.AchievementId) &&
                     string.Equals(a.AchievementId, ach.AchievementId, StringComparison.OrdinalIgnoreCase)) ||
                    (!string.IsNullOrEmpty(a.Name) && !string.IsNullOrEmpty(ach.Name) &&
                     string.Equals(a.Name, ach.Name, StringComparison.OrdinalIgnoreCase)));
                if (existing != null)
                {
                    // Update when: (a) no timestamp yet, (b) existing is an emu sentinel
                    // (epoch or "2000-01-01") and we now have a real timestamp — this
                    // preserves the actual unlock time on subsequent game-info opens.
                    bool existingIsSentinel =
                        string.IsNullOrEmpty(existing.UnlockedAt) ||
                        existing.UnlockedAt.StartsWith("1970-01-01T00:00:00", StringComparison.OrdinalIgnoreCase) ||
                        existing.UnlockedAt.StartsWith("2000-01-01T00:00:00", StringComparison.OrdinalIgnoreCase);
                    if (existingIsSentinel && ach.IsUnlocked)
                        existing.UnlockedAt = ach.UnlockedAt;
                }
                else
                {
                    libEntry.GameAchievements.Add(CloneAchievement(ach));
                }
            }

            if (libEntry.GameAchievements.Count > libEntry.TotalAchievements)
                libEntry.TotalAchievements = libEntry.GameAchievements.Count;

            return System.Threading.Tasks.Task.CompletedTask;
        };
        PlaytimeService.SessionCompleted += (platform, title) =>
        {
            Avalonia.Threading.Dispatcher.UIThread.Post(() =>
            {
                RefreshDashboardLocalGames();

                // Notify the detail view-model so the Play button switches back from "Playing..."
                DetailVm.OnGameSessionEnded(platform, title);

                // Restore the window if it was minimized for the game
                var s = Services.AppSettingsService.Load();
                if (s.MinimizeOnGameLaunch)
                    RestoreWindowRequested?.Invoke();

                // Always clear the "now playing" presence so friends see "Dashboard"
                // (regardless of BroadcastGameStart — session-end clear is unconditional).
                _ = Task.Run(async () =>
                {
                    try { await _client.UpdatePresenceAsync(null).ConfigureAwait(false); }
                    catch { }
                });

                // Sync GamerScore + total game count to cloud so friends and Device B see current values
                _ = Task.Run(async () =>
                {
                    try
                    {
                        int totalPlaytime = _library.Sum(g => g.PlaytimeMinutes);
                        var gs = Models.GamerScore.Compute(totalPlaytime, _achievements.Count);
                        int totalGames = LibraryVm.TotalGames;
                        await _client.UpdateProfileAsync(gamerScore: gs.Total, totalGames: totalGames)
                                     .ConfigureAwait(false);
                    }
                    catch { }
                });

                // Show a session-ended toast notification with the session duration
                int sessionMinutes = PlaytimeService.GetTotalMinutes(platform, title);
                if (sessionMinutes > 0)
                    Services.NotificationService.ShowSessionEndedNotification(title, sessionMinutes);

                StopExophasePolling(platform, title);

                _ = ReconcileSteamPlaytimeAsync(platform, title);
            },
                Avalonia.Threading.DispatcherPriority.Background);
        };

        LoginVm.OnLoginSuccess = OnLoginSuccess;

        // Keep the Quick Menu achievements in sync when an unlock lands while it is open.
        DetailVm.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(DetailVm.AchievementsLabel))
                RefreshQuickMenuAchievementsLive();
        };
        LoginVm.OnCachedAutoLogin = () => _ = Task.Run(async () =>
        {
            try { await TryReconnectAsync().ConfigureAwait(false); }
            catch { /* background refresh failure is non-fatal */ }
        });

        // Wire up OpenDetail from child VMs
        DashboardVm.OnOpenDetail        = OpenDetailFromGame;
        DashboardVm.OnOpenStoreDetail   = OpenDetailFromStoreGame;
        DashboardVm.OnShowRelatedAll    = query => { StoreVm.SearchText = query; Navigate("store"); };
        DashboardVm.OnOpenLocalDetail   = OpenTileFromDashboard;
        DashboardVm.OnContinuePlaying   = LaunchFromCard;
        DashboardVm.OnNavigateToLibrary = () => Navigate("library");
        DashboardVm.OnNavigateToPage    = Navigate;
        DashboardVm.OnOpenQuickMenu    = () => ShowQuickMenu = true;
        DashboardVm.OnOpenSettingsSection = section =>
        {
            SettingsVm.SelectedSection = section;
            Navigate("settings");
        };
        DashboardVm.OnNavigateToMediaSection = section =>
        {
            MediaVm.OpenSection(section);
            Navigate(MediaVm.IsMusicPage ? "music" : "media");
        };
        DashboardVm.OnPlayFocusedCard   = LaunchFromCard;
        DashboardVm.OnOpenFocusedCardDetail = OpenTileFromDashboard;
        DashboardVm.OnMenuFocusedCard = OpenGameMenu;
        DashboardVm.OnViewFriendProfile  = OpenFriendProfile;
        DashboardVm.OnMessageFriend      = friendUsername =>
        {
            Navigate("inbox");
            if (!string.IsNullOrWhiteSpace(friendUsername))
                InboxVm.OpenConversationCommand.Execute(friendUsername);
        };
        DashboardVm.OnResolveCurrentGameContext = () => (
            DetailVm.IsGameRunning ? DetailVm.RunningTitle : null,
            DetailVm.IsGameRunning ? DetailVm.RunningPlatform : null
        );
        DashboardVm.OnInviteFriend = async (friendUsername, gameName, platform, connectionType) =>
        {
            await SendGameRoomInviteAsync(friendUsername, gameName, platform, connectionType);
            return true;
        };
        StreamHostService.InstalledGamesProvider = () => LibraryVm.LocalGames.Select(g => g.Title).ToList();
        StreamHostService.LaunchHandler = title =>
        {
            var game = LibraryVm.LocalGames.FirstOrDefault(g => string.Equals(g.Title, title, StringComparison.OrdinalIgnoreCase));
            if (game == null) return false;
            Avalonia.Threading.Dispatcher.UIThread.Post(() =>
            {
                DetailVm.LoadFromLocalGame(game, 0);
                DetailVm.LaunchGameCommand.Execute(null);
            },
                Avalonia.Threading.DispatcherPriority.Background);
            return true;
        };
        StreamHostService.AccountProvider = () => _profile?.Username ?? "";
        StreamHostService.LibraryProvider = () =>
            LibraryVm.LocalGames.Select(g => (g.Title, "PC", false))
                .Concat(LibraryVm.LocalRoms.Select(r => (r.Title, r.Platform, true))).ToList();
        StreamHostService.RomLaunchHandler = (title, platform) =>
        {
            var rom = LibraryVm.LocalRoms.FirstOrDefault(r =>
                string.Equals(r.Title, title, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(r.Platform, platform, StringComparison.OrdinalIgnoreCase));
            if (rom == null) return false;
            Avalonia.Threading.Dispatcher.UIThread.Post(() =>
            {
                DetailVm.LoadFromLocalRom(rom);
                DetailVm.LaunchGameCommand.Execute(null);
            },
                Avalonia.Threading.DispatcherPriority.Background);
            return true;
        };
        LibraryVm.OnOpenDetail        = OpenDetailFromGame;
        LibraryVm.OnOpenLocalDetail   = OpenDetailFromLocalGame;
        LibraryVm.OnOpenRepackDetail  = OpenDetailFromLocalRepack;
        LibraryVm.OnOpenRomDetail     = OpenDetailFromLocalRom;
        LibraryVm.OnOpenMyGameDetail  = OpenTileFromLibrary;
        LibraryVm.OpenFocusedGameRequested = OpenTileFromLibrary;
        LibraryVm.PlayFocusedGameRequested = LaunchFromCard;
        LibraryVm.MenuFocusedGameRequested = OpenGameMenu;
        LibraryVm.OnBackToDashboard = () => Navigate("dashboard");
        LibraryVm.GamesTheme = SettingsVm.GamesTheme;
        LoginVm.Theme = SettingsVm.LoginTheme;
        LibraryVm.KeyboardTheme = SettingsVm.KeyboardTheme;
        StoreVm.GamesTheme = SettingsVm.GamesTheme;
        StoreVm.StoreTheme = SettingsVm.StoreTheme;
        DetailVm.GameInfoTheme = SettingsVm.GameInfoTheme;
        StoreVm.KeyboardTheme = SettingsVm.KeyboardTheme;
        MediaVm.MoviesTvTheme = SettingsVm.MoviesTvTheme;
        MediaVm.MusicTheme = SettingsVm.MusicTheme;
        void SyncMediaSettings()
        {
            MediaVm.MediaSkipSeconds = SettingsVm.MediaSkipSeconds;
            MediaVm.ShowMovieDetails = SettingsVm.ShowMovieDetails;
            MediaVm.ShowTvDetails = SettingsVm.ShowTvDetails;
            MediaVm.AutoPlayNextEpisode = SettingsVm.AutoPlayNextEpisode;
            MediaVm.MusicShuffle = SettingsVm.MusicShuffle;
            MediaVm.MusicRepeat = SettingsVm.MusicRepeat;
            MediaVm.OnlineInfoEnabled = SettingsVm.OnlineMediaInfo;
            MediaVm.ResumePlayback = SettingsVm.ResumePlayback;
            MediaVm.MarkWatchedPercent = SettingsVm.MarkWatchedPercent;
            MediaVm.SkipWatchedEpisodes = SettingsVm.SkipWatchedEpisodes;
            MediaVm.SubtitlesEnabled = SettingsVm.SubtitlesEnabled;
            MediaVm.SubtitleLanguage = SettingsVm.SubtitleLanguage;
            MediaVm.PipPosition = SettingsVm.PipPosition;
            MediaVm.PipSize = SettingsVm.PipSize;
            Services.MediaMetadataService.Configure(SettingsVm.MovieInfoSource, SettingsVm.TvInfoSource, SettingsVm.MusicInfoSource, SettingsVm.TmdbApiKey, SettingsVm.OmdbApiKey);
        }
        SyncMediaSettings();
        // The Movies & TV settings menu edits the same settings and stores them straight away.
        MediaVm.SettingsEdited = () =>
        {
            SettingsVm.ShowMovieDetails = SettingsVm.ShowTvDetails = MediaVm.ShowMovieDetails;
            SettingsVm.AutoPlayNextEpisode = MediaVm.AutoPlayNextEpisode;
            SettingsVm.SkipWatchedEpisodes = MediaVm.SkipWatchedEpisodes;
            SettingsVm.ResumePlayback = MediaVm.ResumePlayback;
            SettingsVm.OnlineMediaInfo = MediaVm.OnlineInfoEnabled;
            SettingsVm.SubtitlesEnabled = MediaVm.SubtitlesEnabled;
            SettingsVm.SubtitleLanguage = MediaVm.SubtitleLanguage;
            var stored = Services.AppSettingsService.Load();
            stored.ShowMovieDetails = stored.ShowTvDetails = MediaVm.ShowMovieDetails;
            stored.AutoPlayNextEpisode = MediaVm.AutoPlayNextEpisode;
            stored.SkipWatchedEpisodes = MediaVm.SkipWatchedEpisodes;
            stored.ResumePlayback = MediaVm.ResumePlayback;
            stored.OnlineMediaInfo = MediaVm.OnlineInfoEnabled;
            stored.SubtitlesEnabled = MediaVm.SubtitlesEnabled;
            stored.SubtitleLanguage = MediaVm.SubtitleLanguage;
            Services.AppSettingsService.Save(stored);
        };
        MediaVm.MediaPresenceChanged = label =>
        {
            if (DetailVm.IsGameRunning || !Services.AppSettingsService.Load().BroadcastGameStart) return;
            _ = Task.Run(async () => { try { await _client.UpdatePresenceAsync(label).ConfigureAwait(false); } catch { } });
        };
        SettingsVm.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName is nameof(SettingsViewModel.MediaSkipSeconds) or nameof(SettingsViewModel.ShowMovieDetails)
                or nameof(SettingsViewModel.ShowTvDetails) or nameof(SettingsViewModel.AutoPlayNextEpisode)
                or nameof(SettingsViewModel.MusicShuffle) or nameof(SettingsViewModel.MusicRepeat) or nameof(SettingsViewModel.OnlineMediaInfo)
                or nameof(SettingsViewModel.ResumePlayback) or nameof(SettingsViewModel.MarkWatchedPercent)
                or nameof(SettingsViewModel.SkipWatchedEpisodes) or nameof(SettingsViewModel.PipPosition)
                or nameof(SettingsViewModel.SubtitlesEnabled) or nameof(SettingsViewModel.SubtitleLanguage)
                or nameof(SettingsViewModel.PipSize) or nameof(SettingsViewModel.MovieInfoSource) or nameof(SettingsViewModel.TvInfoSource) or nameof(SettingsViewModel.MusicInfoSource)
                or nameof(SettingsViewModel.TmdbApiKey) or nameof(SettingsViewModel.OmdbApiKey))
                SyncMediaSettings();
            if (e.PropertyName == nameof(SettingsViewModel.MoviesTvTheme))
                MediaVm.MoviesTvTheme = SettingsVm.MoviesTvTheme;
            if (e.PropertyName == nameof(SettingsViewModel.MusicTheme))
                MediaVm.MusicTheme = SettingsVm.MusicTheme;
            if (e.PropertyName == nameof(SettingsViewModel.DesignTheme))
                OnPropertyChanged(nameof(PageVerticalScrollBar));
            if (e.PropertyName == nameof(SettingsViewModel.GamesTheme))
                { LibraryVm.GamesTheme = SettingsVm.GamesTheme; StoreVm.GamesTheme = SettingsVm.GamesTheme; }
            if (e.PropertyName == nameof(SettingsViewModel.StoreTheme))
                StoreVm.StoreTheme = SettingsVm.StoreTheme;
            if (e.PropertyName == nameof(SettingsViewModel.LoginTheme))
                LoginVm.Theme = SettingsVm.LoginTheme;
            if (e.PropertyName == nameof(SettingsViewModel.KeyboardTheme))
                { LibraryVm.KeyboardTheme = SettingsVm.KeyboardTheme; StoreVm.KeyboardTheme = SettingsVm.KeyboardTheme; }
            if (e.PropertyName == nameof(SettingsViewModel.GameInfoTheme))
                DetailVm.GameInfoTheme = SettingsVm.GameInfoTheme;
        };
        // Dashboard customisation (Settings → Design → ⚙): the options belong to the applied dashboard design.
        _appliedDashboardDesign = DashboardCatalog.Normalise(SettingsVm.DesignTheme);
        DashboardVm.Options.Load(_appliedDashboardDesign, LoadDashboardOptions(_appliedDashboardDesign));
        SettingsVm.DashboardOptionsChanged = (design, options) =>
        {
            if (string.Equals(design, _appliedDashboardDesign, StringComparison.OrdinalIgnoreCase))
                DashboardVm.Options.Load(design, options);
        };
        SettingsVm.SettingsApplied += () =>
        {
            _appliedDashboardDesign = DashboardCatalog.Normalise(SettingsVm.DesignTheme);
            DashboardVm.Options.Load(_appliedDashboardDesign, LoadDashboardOptions(_appliedDashboardDesign));
            OnPropertyChanged(nameof(PageVerticalScrollBar));
            LibraryVm.RefreshShelves();
        };
        StoreVm.OnOpenDetail          = OpenDetailFromStoreGame;
        DashboardVm.StoreCatalogProvider = () => StoreVm.CatalogForRecommendations();
        StoreVm.CatalogChanged += () => DashboardVm.RefreshShelves();
        FriendsVm.OnViewFriendProfile = OpenFriendProfile;
        FriendsVm.OnInviteFriend = async (friendUsername, gameName, platform, connectionType) =>
        {
            await SendGameRoomInviteAsync(friendUsername, gameName, platform, connectionType);
            return true;
        };
        FriendsVm.OnResolveCurrentGameContext = () => (
            DetailVm.IsGameRunning ? DetailVm.RunningTitle : null,
            DetailVm.IsGameRunning ? DetailVm.RunningPlatform : null
        );
        // Keep dashboard Friends section in sync whenever the friends list updates
        FriendsVm.OnlineFriends.CollectionChanged  += (_, _) => _PushFriendsToDashboard();
        FriendsVm.OfflineFriends.CollectionChanged += (_, _) => _PushFriendsToDashboard();
        InboxVm.OnViewFriendProfile   = OpenFriendProfile;
        InboxVm.BeforeInviteAccepted  = JoinInvitedRoomAsync;
        InboxVm.OnInviteAccepted      = TryLaunchAcceptedInvite;

        // Start background scanner regardless of login state
        _scanner = new GameScannerService();
        // Wire the rebuild-complete callback so cover enrichment always runs after
        // _allMyGames is fully populated — eliminates the race condition where
        // EnrichMyGamesListAsync ran before ScheduleRebuild had finished.
        LibraryVm.OnMyGamesRebuilt = () =>
        {
            ApplyLocalCovers(LibraryVm.GetMyGameCardsDictionary().Values);
            _ = EnrichMyGamesListAsync();
            // Populate achievement labels on My Games cards from the in-memory achievements list
            _ = RefreshMyGamesAchievementLabelsAsync();
        };
        _scanner.GamesUpdated += games =>
        {
            DevLogService.Log($"[Scanner] GamesUpdated: {games.Count} local games found.");
            LibraryVm.UpdateLocalGames(games);
            RefreshDashboardLocalGames();
            if (BackgroundMetadataCachingEnabled())
            {
                // Trigger background metadata caching for the newly found PC games
                _ = Task.Run(() => BackgroundCacheLocalGamesAsync());
            }
        };
        _scanner.RepacksUpdated += repacks =>
        {
            DevLogService.Log($"[Scanner] RepacksUpdated: {repacks.Count} repacks found.");
            LibraryVm.UpdateRepacks(repacks);
            RefreshDashboardLocalGames();
        };
        _scanner.RomsUpdated += roms =>
        {
            DevLogService.Log($"[Scanner] RomsUpdated: {roms.Count} ROMs found.");
            LibraryVm.UpdateRoms(roms);
            RefreshDashboardLocalGames();
            _ = Task.Run(() => QueueUnknownRomsForDatabaseAsync(roms));
            if (BackgroundMetadataCachingEnabled())
            {
                // Trigger background metadata caching for the newly found ROMs
                _ = Task.Run(() => BackgroundCacheLocalGamesAsync());
            }
        };
    }

    /// <summary>
    /// Queues local ROMs missing from the games database. The scheduled process-db-queue workflow checks the
    /// database, verifies each game via a provider (Wikipedia) and adds it so other users get it too.
    /// </summary>
    private static readonly HashSet<string> _romVerifyChecked = new();

    private static async Task QueueUnknownRomsForDatabaseAsync(IReadOnlyList<LocalRom> roms)
    {
        try
        {
            foreach (var rom in roms.ToList())
            {
                if (!Services.GitHubDataService.IsLegitRom(rom)) continue;
                if (!await Services.GitHubDataService.IsMissingFromDatabaseAsync(rom).ConfigureAwait(false)) continue;
                string platform = Models.PlatformHelper.NormalizePlatform(rom.Platform);
                string checkKey = platform + "|" + rom.Title.ToLowerInvariant();
                lock (_romVerifyChecked) { if (!_romVerifyChecked.Add(checkKey)) continue; }
                try
                {
                    // The process-db-queue workflow verifies the game with a provider before adding it
                    Services.DatabaseContributionQueue.EnqueueRom(platform, rom.Title, rom.TitleId);
                }
                catch (Exception ex)
                {
                    lock (_romVerifyChecked) _romVerifyChecked.Remove(checkKey);
                    DevLogService.Log($"[DbQueue] Queueing '{rom.Title}' failed: {ex.Message}");
                }
            }
        }
        catch (Exception ex) { DevLogService.Log($"[DbQueue] ROM check failed: {ex.Message}"); }
    }

    /// <summary>Settings → Games: PC games and ROMs can each be limited to already-cached metadata.</summary>
    private static bool OnlineMetadataAllowed(string platform)
    {
        var st = Services.AppSettingsService.Load();
        string provider = string.Equals(platform, "PC", StringComparison.OrdinalIgnoreCase) ? st.GameMetadataProvider : st.RomMetadataProvider;
        return !string.Equals(provider, "Cache only", StringComparison.OrdinalIgnoreCase);
    }

    public void BeginStartup()
    {
        if (Interlocked.Exchange(ref _startupBegun, 1) == 1)
            return;

        DevLogService.Log("[MainViewModel] BeginStartup — starting deferred startup tasks.");

        DevLogService.Log("[Scanner] Starting background game scanner…");
        _ = Task.Run(() => _scanner.StartAsync());

        var settings = Services.AppSettingsService.Load();
        if (settings.AutoUpdate)
            _ = Services.GitHubDataService.CheckForUpdatesAsync();

        _ = Services.SwitchTranslateService.SyncAsync();
        _ = LoginVm.TryAutoLoginAsync();
    }

    /// <summary>
    /// Enters demo / screenshot mode: skips authentication and pre-populates
    /// every page with rich, realistic sample data so screenshots can be taken
    /// on any machine without a live backend connection.
    /// Called by <see cref="App.OnFrameworkInitializationCompleted"/> when
    /// <see cref="DemoMode.IsEnabled"/> is true.
    /// </summary>
    public void LoadDemo()
    {
        // ── Demo profile ─────────────────────────────────────────────────
        _profile = new UserProfile
        {
            Username  = "Koriebonx98",
            Email     = "koriebonx98@gameos.io",
            CreatedAt = "2023-09-12T08:00:00Z",
        };

        // ── Demo library (mix of platforms, realistic dates) ─────────────
        _library = new List<Game>
        {
            new() { Title = "Cyberpunk 2077",          Platform = "PC",     Genre = "RPG",        Rating = 9.1, AddedAt = "2025-01-10T12:00:00Z",
                    CoverUrl = "https://media.rawg.io/media/games/26d/26d4437715bee60138dab4a7c8c59c92.jpg",
                    CoverColor = "#1a1a2e", CoverGradient = "#1a1a2e,#16213e",
                    Description = "An open-world action RPG set in Night City." },
            new() { Title = "Elden Ring",               Platform = "PC",     Genre = "Action RPG", Rating = 9.6, AddedAt = "2025-02-14T09:30:00Z",
                    CoverUrl = "https://media.rawg.io/media/games/b45/b45575f34285f2c4479c9a5f719d972e.jpg",
                    CoverColor = "#1c0a00", CoverGradient = "#1c0a00,#6e2400" },
            new() { Title = "Baldur's Gate 3",          Platform = "PC",     Genre = "RPG",        Rating = 9.8, AddedAt = "2025-03-01T15:00:00Z",
                    CoverUrl = "https://media.rawg.io/media/games/618/618c2031a07bbff6b4f611f10b6bcdbc.jpg",
                    CoverColor = "#0d1b2a", CoverGradient = "#0d1b2a,#1b4332" },
            new() { Title = "God of War Ragnarök",      Platform = "PS5",    Genre = "Action",     Rating = 9.7, AddedAt = "2025-02-05T08:00:00Z",
                    CoverUrl = "https://media.rawg.io/media/games/fc1/fc1307a2774506b5bd65d7e8424664a7.jpg",
                    CoverColor = "#1a0a00", CoverGradient = "#1a0a00,#8b0000" },
            new() { Title = "The Last of Us Part II",   Platform = "PS4",    Genre = "Action",     Rating = 9.5, AddedAt = "2025-01-22T10:00:00Z",
                    CoverUrl = "https://cdn2.steamgriddb.com/grid/3a96a1164364c063f40ce33aaf971783.png",
                    CoverColor = "#0a1a08", CoverGradient = "#0a1a08,#1a3a10" },
            new() { Title = "Mario Kart 8 Deluxe",      Platform = "Switch", Genre = "Racing",     Rating = 9.7, AddedAt = "2025-06-01T10:00:00Z",
                    CoverUrl = "https://cdn2.steamgriddb.com/grid/9cd6d894098e748716960bfcf9dbe115.png",
                    CoverColor = "#c00000", CoverGradient = "#c00000,#ff6b00" },
            new() { Title = "Halo Infinite",             Platform = "Xbox",   Genre = "FPS",        Rating = 8.5, AddedAt = "2025-01-20T11:00:00Z",
                    CoverUrl = "https://media.rawg.io/media/games/3ea/3ea3c9bbd940b6cb7f2139e42d3d443f.jpg",
                    CoverColor = "#003153", CoverGradient = "#003153,#0056a8" },
            new() { Title = "Hogwarts Legacy",           Platform = "PC",     Genre = "RPG",        Rating = 8.7, AddedAt = "2025-04-01T10:00:00Z",
                    CoverUrl = "https://media.rawg.io/media/games/5ec/5ecac5cb026ec26a56efcc546364e348.jpg",
                    CoverColor = "#1e0a2a", CoverGradient = "#1e0a2a,#4a0080" },
            new() { Title = "Zelda: Tears of the Kingdom", Platform = "Switch", Genre = "Adventure", Rating = 9.9, AddedAt = "2025-04-15T14:00:00Z",
                    CoverColor = "#0a1628", CoverGradient = "#0a1628,#1a4a6e" },
            new() { Title = "God of War",                Platform = "PS4",    Genre = "Action",     Rating = 9.6, AddedAt = "2025-01-18T07:30:00Z",
                    CoverUrl = "https://cdn2.steamgriddb.com/grid/368b80128d9e529adf93f7ce84dfaca0.jpg",
                    CoverColor = "#1a0500", CoverGradient = "#1a0500,#5c1500" },
        };

        // ── Demo achievements ─────────────────────────────────────────────
        _achievements = new List<Achievement>
        {
            new() { Name = "Night City Legend",   GameTitle = "Cyberpunk 2077",         UnlockedAt = "2025-01-15T14:00:00Z" },
            new() { Name = "Elden Lord",           GameTitle = "Elden Ring",              UnlockedAt = "2025-02-20T11:30:00Z" },
            new() { Name = "Illithid Powers",      GameTitle = "Baldur's Gate 3",         UnlockedAt = "2025-03-10T16:00:00Z" },
            new() { Name = "Platinum Kart Racer",  GameTitle = "Mario Kart 8 Deluxe",     UnlockedAt = "2025-06-05T09:00:00Z" },
            new() { Name = "Muspelheim Conquered", GameTitle = "God of War Ragnarök",     UnlockedAt = "2025-02-10T18:00:00Z" },
        };

        // ── Demo local games (scanner results replaced with richer entries) ─
        var demoLocalGames = new List<LocalGame>
        {
            new() { Title = "Cyberpunk 2077",    ExecutablePath = "/Games/Cyberpunk 2077/Cyberpunk2077.elf",    ExecutableType = "elf", DriveRoot = "/Games" },
            new() { Title = "The Witcher 3",     ExecutablePath = "/Games/The Witcher 3/witcher3.elf",          ExecutableType = "elf", DriveRoot = "/Games" },
            new() { Title = "Grand Theft Auto V",ExecutablePath = "/Games/Grand Theft Auto V/GTAV.elf",         ExecutableType = "elf", DriveRoot = "/Games" },
        };

        var demoRepacks = new List<LocalRepack>
        {
            new() { Title = "Elden Ring",         FilePath = "/Repacks/Elden Ring [FitGirl Repack].iso",       FileType = "iso",  SizeBytes = 30_000_000_000L },
            new() { Title = "Baldur's Gate 3",    FilePath = "/Repacks/Baldurs Gate 3 [DODI Repack].zip",      FileType = "zip",  SizeBytes = 64_000_000_000L },
            new() { Title = "Resident Evil 4",    FilePath = "/Repacks/Resident Evil 4 [Repack].rar",          FileType = "rar",  SizeBytes = 12_500_000_000L },
        };

        var demoRoms = new List<LocalRom>
        {
            new() { Title = "Halo 3",             Platform = "Xbox 360", FilePath = "/Roms/Xbox 360/Games/Halo 3.iso",              FileType = "iso",  SizeBytes = 6_800_000_000L  },
            new() { Title = "Gears of War",       Platform = "Xbox 360", FilePath = "/Roms/Xbox 360/Games/Gears of War.iso",        FileType = "iso",  SizeBytes = 7_200_000_000L  },
            new() { Title = "Forza Motorsport 4", Platform = "Xbox 360", FilePath = "/Roms/Xbox 360/Games/Forza Motorsport 4.iso",  FileType = "iso",  SizeBytes = 8_100_000_000L  },
            new() { Title = "God of War III",     Platform = "PS3",      FilePath = "/Roms/PS3/Games/God of War III.iso",           FileType = "iso",  SizeBytes = 35_000_000_000L },
            new() { Title = "Uncharted 2",        Platform = "PS3",      FilePath = "/Roms/PS3/Games/Uncharted 2.iso",              FileType = "iso",  SizeBytes = 25_000_000_000L },
            new() { Title = "Breath of the Wild", Platform = "Switch",   FilePath = "/Roms/Switch/Games/Breath of the Wild.nsp",    FileType = "nsp",  SizeBytes = 14_200_000_000L },
            new() { Title = "Red Dead Redemption", Platform = "Xbox 360",FilePath = "/Roms/Xbox 360/Games/Red Dead Redemption.iso", FileType = "iso",  SizeBytes = 7_600_000_000L  },
        };

        // Push local data into LibraryViewModel directly (bypasses file-system scanner)
        LibraryVm.UpdateLocalGames(demoLocalGames);
        LibraryVm.UpdateRepacks(demoRepacks);
        LibraryVm.UpdateRoms(demoRoms);

        // ── Load child view models ─────────────────────────────────────────
        DashboardVm.Load(_profile, _library, _achievements);
        LibraryVm.Load(_library);
        StoreVm.Load(GameCatalog.Store, _library, _profile, _client, false);
        ProfileVm.Load(_profile, _library, _achievements, false);
        FriendsVm.LoadDemo();
        InboxVm.LoadDemo(_profile.Username);
        SettingsVm.LoadAccount(_profile, _library);

        // Push demo friends into dashboard
        _PushFriendsToDashboard();

        // Optional screenshot helper:
        //   GAMEOS_DEMO_QUICKMENU_THEME=<theme>  (e.g. Wii, Switch, SteamBPM)
        //   GAMEOS_DEMO_SHOW_QUICKMENU=1         (auto-open quick menu in demo mode)
        var demoQuickMenuTheme = Environment.GetEnvironmentVariable("GAMEOS_DEMO_QUICKMENU_THEME");
        if (!string.IsNullOrWhiteSpace(demoQuickMenuTheme))
            SettingsVm.QuickMenuTheme = demoQuickMenuTheme.Trim();

        // Pre-fetch cover art for the unified My Games cards
        _ = EnrichMyGamesListAsync();
        _ = EnrichDashboardCoversAsync();

        // Open the inline conversation for screenshot purposes
        FriendsVm.OpenConversationDemo();

        // Skip the login screen
        ShowLogin = false;
        ShowMain  = true;
        ActivePage = "dashboard";
        OpenFirstRunSetupIfNeeded();

        if (string.Equals(Environment.GetEnvironmentVariable("GAMEOS_DEMO_SHOW_QUICKMENU"), "1", StringComparison.Ordinal))
            ToggleQuickMenu();
    }

    private void OnLoginSuccess(UserProfile profile, List<Game> library,
                                List<Achievement> achievements, bool isOffline)
    {
        _profile      = profile;
        _library      = DeduplicateLibrary(library);
        _achievements = achievements;
        MergeAchievementsIntoLibrary(_library, _achievements);

        IsOfflineMode = isOffline;

        bool isAdmin = _client.IsAdmin;

        DevLogService.Log($"[MainViewModel] OnLoginSuccess: user='{profile.Username}'  games={library.Count}  achievements={achievements.Count}  offline={isOffline}  isAdmin={isAdmin}");

        // Create the per-user data folder hierarchy beneath the executable
        UserDataService.CreateUserFolders(profile.Username);

        // Switch the playtime service to the current user's private data folder
        // so playtime records are stored per-account, not per-device.
        PlaytimeService.SetCurrentUser(profile.Username);
        _playtimeSvc.ConfigureWatchdog(_client.IsBackendMode ? Services.BackendApiService.BackendUrl ?? "http://localhost:3000" : null,
            _client.IsBackendMode && !isOffline ? _client.Token : null);
        MediaStatsService.SetCurrentUser(profile.Username);
        Services.StoreAccountsService.SetCurrentUser(profile.Username);
        SettingsVm.LoadStoreAccounts();

        // Attach the logged-in username to the detail view-model so review submissions
        // are correctly attributed to the right user.
        DetailVm.SetCurrentUser(profile.Username);

        var watchdogRecoveries = PlaytimeService.ImportWatchdogSessions();
        foreach (var (_, recovery) in watchdogRecoveries)
        {
            var game = library.FirstOrDefault(g =>
                string.Equals(g.Platform, recovery.Platform, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(g.Title, recovery.Title, StringComparison.OrdinalIgnoreCase));
            if (game != null)
                game.PlaytimeMinutes = Math.Max(game.PlaytimeMinutes, recovery.TotalMinutes);
        }
        // Apply stored playtime data to the library so the dashboard shows accurate totals
        PlaytimeService.ApplyStoredPlaytime(library);

        // Save data to local cache so the next launch can restore it offline.
        // Only save when we actually fetched from the server (isOffline = false).
        if (!isOffline)
        {
            if (_client.IsBackendMode && watchdogRecoveries.Count > 0)
                _ = SyncWatchdogRecoveriesAsync(profile.Username, watchdogRecoveries);
            DevLogService.Log("[MainViewModel] Online mode — saving offline cache and starting background services.");
            var cacheGames = library.ToList();
            var cacheAchievements = achievements.ToList();
            _ = Task.Run(() => _offlineCache.Save(profile.Username, profile, cacheGames, cacheAchievements));

            // Flush any pending offline changes now that we are back online
            _ = FlushPendingChangesAsync(profile.Username);

            // Update presence immediately on login so the user appears “Online” to friends,
            // then start a background heartbeat that refreshes it every 2 minutes — mirroring
            // the web app's updatePresence() call at startup + setInterval every 2 minutes.
            _ = _client.UpdatePresenceAsync();
            StartPresenceHeartbeat();

            // Start polling friend presence to fire notifications
            StartFriendPresencePolling();

            // Start periodic sync check only when background sync polling is enabled.
            if (BackgroundSyncChecksEnabled())
                StartSyncCheckTimer();

            if (Services.AppSettingsService.Load().AppAutoUpdate)
            {
                _ = CheckForLauncherUpdateAsync();
                StartLauncherUpdateTimer();
            }

            // Start the sync-signal heartbeat poller only when background sync polling is enabled.
            if (BackgroundSyncChecksEnabled())
                StartHeartbeatPoller();

            // Load cloud playtime from the backend and apply it to the library.
            // Cloud data is the source of truth — it overrides the local cache so
            // playtime is the same regardless of which device the user logs in from.
            _ = ApplyCloudPlaytimeAsync(library);

            // Subscribe to session-saved events so completed play sessions are
            // immediately pushed to the cloud activity log.
            PlaytimeService.SessionSaved += OnSessionSaved;

            if (BackgroundMetadataCachingEnabled())
            {
                // Start background metadata caching for cloud library games and local games
                _ = Task.Run(() => BackgroundCacheLibraryAsync(library));
                _ = Task.Run(() => BackgroundCacheLocalGamesAsync());
            }

            // Seed any bundled Switch achievement JSON files to the Games.Database if they
            // are not already there (best-effort; runs silently in the background).
            _ = Task.Run(() => TrySeedSwitchGameAchievementsAsync());

            // Sync per-game achievement data from the cloud for devices that don't have
            // a Steam API key or haven't yet populated the local per-game cache.
            // Runs in background so it does not delay the login screen transition.
            _ = BackgroundSyncPerGameAchievementsFromCloudAsync();
        }
        else
        {
            System.Diagnostics.Debug.WriteLine(
                $"[MainViewModel] Offline mode — loaded cached data for '{profile.Username}'.");
            DevLogService.Log($"[MainViewModel] Offline mode — loaded cached data for '{profile.Username}'.");

            // Start the reconnect timer so the app automatically transitions back online
            // as soon as a live server connection becomes available.
            if (!LocalAccountService.IsLocal(profile.Username))
                StartOfflineReconnectTimer();
        }

        // Card/playtime preparation runs off the UI thread; the dashboard is populated once it is ready
        // (a newer scheduled reload supersedes this one).
        DevLogService.Log("[MainViewModel] Loading child view models…");
        ScheduleDashboardReload(0);
        LibraryVm.Load(library);
        StoreVm.Load(GameCatalog.Store, library, profile, _client, isAdmin);
        ProfileVm.Load(profile, library, achievements, isAdmin);
        FriendsVm.Load(_client, profile.Username);
        // Preload the inbox so invite polling, toasts and the Quick Guide work before the Inbox page is opened.
        InboxVm.Load(_client, profile.Username);
        SettingsVm.LoadAccount(profile, library);

        // Wire the Steam library import action so the Settings button calls through
        // to the Steam Web API and re-populates the library with the results.
        SettingsVm.ImportSteamLibraryAction = async (apiKey, steamUserId) =>
        {
            try
            {
                var steamGames = await Services.SteamGameImportService
                    .FetchAndSaveAsync(apiKey, steamUserId, profile.Username)
                    .ConfigureAwait(false);

                // Merge Steam games into the cloud library: add any title not already present
                int added = 0;
                var existingTitles = new System.Collections.Generic.HashSet<string>(
                    _library.Select(g => g.Title), StringComparer.OrdinalIgnoreCase);

                // Build a title→Game lookup to avoid O(n²) when updating SteamAppId on existing entries
                var libraryByTitle = _library
                    .Where(g => g.SteamAppId == null)
                    .GroupBy(g => g.Title, StringComparer.OrdinalIgnoreCase)
                    .ToDictionary(grp => grp.Key, grp => grp.First(),
                                  StringComparer.OrdinalIgnoreCase);

                // Also build an AppId→Game lookup so that games already in the library
                // under a different title variant are not re-added as duplicates.
                var libraryByAppId = _library
                    .Where(g => g.SteamAppId.HasValue && g.SteamAppId.Value > 0)
                    .GroupBy(g => g.SteamAppId!.Value)
                    .ToDictionary(grp => grp.Key, grp => grp.First());

                foreach (var sg in steamGames)
                {
                    // Skip if already present by AppId (handles same game under a different title)
                    if (sg.AppId > 0 && libraryByAppId.ContainsKey(sg.AppId)) continue;

                    if (!existingTitles.Contains(sg.Name))
                    {
                        var newGame = new Models.Game
                        {
                            Platform        = "PC",
                            Title           = sg.Name,
                            CoverUrl        = sg.CoverUrl,
                            AddedAt         = DateTime.UtcNow.ToString("O"),
                            PlaytimeMinutes = sg.PlaytimeMinutes,
                            TitleId         = sg.AppId.ToString(),
                            SteamAppId      = sg.AppId,
                        };
                        _library.Add(newGame);
                        existingTitles.Add(sg.Name);
                        added++;
                    }
                    else if (libraryByTitle.TryGetValue(sg.Name, out var existing))
                    {
                        // Stamp SteamAppId on existing entry if not yet set
                        existing.SteamAppId = sg.AppId;
                    }
                }

                // Merge Steam playtime into local sessions (take the maximum, avoid double-counting)
                var importSettings = Services.AppSettingsService.Load();
                if (importSettings.EnableSteamSync)
                {
                    foreach (var sg in steamGames.Where(g => g.PlaytimeMinutes > 0))
                        Services.PlaytimeService.MergeExternalMinutes("PC", sg.Name,
                            sg.PlaytimeMinutes, _library);
                }

                if (steamGames.Count > 0)
                    _ = SyncSteamOwnedGamesToCloudAsync(steamGames);

                // Sync Steam achievements for all games with community stats.
                // Fetches unlocked achievements and uploads them to the cloud so
                // the detail view shows which achievements the user has earned.
                // Prioritise played games; unplayed ones are checked in background.
                if (importSettings.EnableAchievementAutoSync &&
                    !string.IsNullOrWhiteSpace(steamUserId) &&
                    !string.IsNullOrWhiteSpace(apiKey))
                {
                    _ = SyncSteamAchievementsAsync(apiKey, steamUserId,
                            steamGames.OrderByDescending(g => g.PlaytimeMinutes).ToList());
                }

                // Contribute new Steam games to the public Games.Database so other
                // users who have the same game can benefit from the metadata.
                if (added > 0)
                {
                    foreach (var sg in steamGames)
                        Services.DatabaseContributionQueue.EnqueueSteamGame(sg.AppId, sg.Name);
                }

                // Refresh the library view with the updated data
                Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                {
                    LibraryVm.Load(_library);
                },
                Avalonia.Threading.DispatcherPriority.Background);

                // Sync steamUserId + new total game count to the cloud profile so other
                // devices and friends see the updated values.
                _ = Task.Run(async () =>
                {
                    try
                    {
                        int totalGames = _library.Count;
                        await _client.UpdateProfileAsync(steamUserId: steamUserId, totalGames: totalGames)
                                     .ConfigureAwait(false);
                        DevLogService.Log($"[Steam Import] Synced steamUserId and totalGames ({totalGames}) to cloud profile.");
                    }
                    catch { }
                });

                return $"✅  Imported {steamGames.Count} Steam games ({added} new added to library).";
            }
            catch (Exception ex)
            {
                return $"❌  Import failed: {ex.Message}";
            }
        };

        // Wire Steam ID linking to enforce uniqueness on the backend
        SettingsVm.LinkSteamIdAction = async steamId =>
        {
            try { return await _client.LinkSteamIdAsync(steamId).ConfigureAwait(false); }
            catch { return null; /* non-critical — link errors shown inline */ }
        };

        _ = Task.Run(MergeOwnedStoreGames);

        // Load cached Steam games from the previous session into the library immediately
        _ = Task.Run(() =>
        {
            var cached = Services.SteamGameImportService.LoadCached(profile.Username);
            if (cached.Count > 0)
            {
                var existingTitles = new System.Collections.Generic.HashSet<string>(
                    _library.Select(g => g.Title), StringComparer.OrdinalIgnoreCase);
                var libraryByTitle = _library
                    .Where(g => g.SteamAppId == null)
                    .GroupBy(g => g.Title, StringComparer.OrdinalIgnoreCase)
                    .ToDictionary(grp => grp.Key, grp => grp.First(),
                                  StringComparer.OrdinalIgnoreCase);
                var libraryByAppId = _library
                    .Where(g => g.SteamAppId.HasValue && g.SteamAppId.Value > 0)
                    .GroupBy(g => g.SteamAppId!.Value)
                    .ToDictionary(grp => grp.Key, grp => grp.First());
                int added = 0;
                foreach (var sg in cached)
                {
                    if (sg.AppId > 0 && libraryByAppId.ContainsKey(sg.AppId)) continue;
                    if (!existingTitles.Contains(sg.Name))
                    {
                        _library.Add(new Models.Game
                        {
                            Platform        = "PC",
                            Title           = sg.Name,
                            CoverUrl        = sg.CoverUrl,
                            AddedAt         = DateTime.UtcNow.ToString("O"),
                            PlaytimeMinutes = sg.PlaytimeMinutes,
                            TitleId         = sg.AppId.ToString(),
                            SteamAppId      = sg.AppId,
                        });
                        existingTitles.Add(sg.Name);
                        added++;
                    }
                    else if (libraryByTitle.TryGetValue(sg.Name, out var existing))
                    {
                        existing.SteamAppId = sg.AppId;
                    }
                }
                if (added > 0)
                {
                    Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                    {
                        LibraryVm.Load(_library);
                        ProfileVm.Load(_profile, _library, _achievements, _client.IsAdmin);
                    },
                Avalonia.Threading.DispatcherPriority.Background);
                }
            }
        });

        // Auto-refresh Steam library in the background on login when the cache is stale
        // (older than 24 hours) and the user has a Steam API key and Steam ID configured.
        if (!isOffline)
        {
            _ = Task.Run(async () =>
            {
                try
                {
                    var settings = Services.AppSettingsService.Load();
                    if (string.IsNullOrWhiteSpace(settings.SteamApiKey) ||
                        string.IsNullOrWhiteSpace(settings.SteamUserId))
                        return;

                    // Only auto-refresh if the cache is absent or older than 24 hours
                    string cachePath = Services.SteamGameImportService.GetCachePath(profile.Username);
                    bool cacheIsStale = !System.IO.File.Exists(cachePath) ||
                        (DateTime.UtcNow - System.IO.File.GetLastWriteTimeUtc(cachePath)).TotalHours >= 24;

                    List<Services.SteamOwnedGame> steamGames;
                    if (cacheIsStale)
                    {
                        steamGames = await Services.SteamGameImportService
                            .FetchAndSaveAsync(settings.SteamApiKey, settings.SteamUserId, profile.Username)
                            .ConfigureAwait(false);
                    }
                    else
                    {
                        // Cache is still fresh — use it directly for achievement scraping
                        steamGames = Services.SteamGameImportService.LoadCached(profile.Username);
                    }

                    if (cacheIsStale && steamGames.Count > 0)
                    {
                        int added = 0;
                        var existingTitles = new System.Collections.Generic.HashSet<string>(
                            _library.Select(g => g.Title), StringComparer.OrdinalIgnoreCase);
                        var libraryByTitle = _library
                            .Where(g => g.SteamAppId == null)
                            .GroupBy(g => g.Title, StringComparer.OrdinalIgnoreCase)
                            .ToDictionary(grp => grp.Key, grp => grp.First(),
                                          StringComparer.OrdinalIgnoreCase);
                        var libraryByAppId = _library
                            .Where(g => g.SteamAppId.HasValue && g.SteamAppId.Value > 0)
                            .GroupBy(g => g.SteamAppId!.Value)
                            .ToDictionary(grp => grp.Key, grp => grp.First());
                        foreach (var sg in steamGames)
                        {
                            if (sg.AppId > 0 && libraryByAppId.ContainsKey(sg.AppId)) continue;
                            if (!existingTitles.Contains(sg.Name))
                            {
                                _library.Add(new Models.Game
                                {
                                    Platform        = "PC",
                                    Title           = sg.Name,
                                    CoverUrl        = sg.CoverUrl,
                                    AddedAt         = DateTime.UtcNow.ToString("O"),
                                    PlaytimeMinutes = sg.PlaytimeMinutes,
                                    TitleId         = sg.AppId.ToString(),
                                    SteamAppId      = sg.AppId,
                                });
                                existingTitles.Add(sg.Name);
                                added++;
                            }
                            else if (libraryByTitle.TryGetValue(sg.Name, out var existing))
                            {
                                existing.SteamAppId = sg.AppId;
                            }
                        }

                        // Merge Steam playtime (take max, avoid double-counting)
                        if (settings.EnableSteamSync)
                        {
                            foreach (var sg in steamGames.Where(g => g.PlaytimeMinutes > 0))
                                Services.PlaytimeService.MergeExternalMinutes("PC", sg.Name,
                                    sg.PlaytimeMinutes, _library);
                        }

                        if (added > 0)
                        {
                            DevLogService.Log($"[Steam Auto-Sync] Added {added} new Steam games to library.");

                            // Trigger workflow to add new Steam games to the public Games.Database.
                            // ContributeSteamGamesToDatabaseAsync filters to truly new games internally.
                            foreach (var sg in steamGames)
                                Services.DatabaseContributionQueue.EnqueueSteamGame(sg.AppId, sg.Name);

                            Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                            {
                                LibraryVm.Load(_library);
                                ProfileVm.Load(_profile, _library, _achievements, _client.IsAdmin);
                            },
                Avalonia.Threading.DispatcherPriority.Background);
                        }
                    }

                    // ── Startup achievement scraping ────────────────────────────────────
                    // On every app start, scrape Steam achievements for all library games
                    // that have a SteamAppId so achievements are always up-to-date and
                    // sync across devices via the cloud.  Runs regardless of cache staleness.
                    if (steamGames.Count > 0)
                    {
                        _ = SyncSteamOwnedGamesToCloudAsync(steamGames);
                    }

                    if (settings.EnableAchievementAutoSync && steamGames.Count > 0)
                    {
                        // Prioritise games the user has played (playtime > 0) then others
                        var toSync = steamGames
                            .OrderByDescending(g => g.PlaytimeMinutes)
                            .ToList();
                        _ = SyncSteamAchievementsAsync(settings.SteamApiKey, settings.SteamUserId, toSync);
                    }
                }
                catch { /* best-effort — Steam sync failure must not block login */ }
            });
        }

        // ── Cross-device SteamUserId sync ─────────────────────────────────────
        // If the cloud profile carries a steamUserId and this device's local AppSettings
        // don't have one yet, populate local settings so Steam import works without
        // the user having to re-enter their Steam ID on every device.
        if (!isOffline && !string.IsNullOrWhiteSpace(profile.SteamUserId))
        {
            _ = Task.Run(() =>
            {
                try
                {
                    var settings = Services.AppSettingsService.Load();
                    if (string.IsNullOrWhiteSpace(settings.SteamUserId))
                    {
                        settings.SteamUserId = profile.SteamUserId!;
                        Services.AppSettingsService.Save(settings);
                        Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                            SettingsVm.SteamUserId = settings.SteamUserId,
                Avalonia.Threading.DispatcherPriority.Background);
                        DevLogService.Log($"[Steam Sync] Populated local SteamUserId from cloud profile.");
                    }
                }
                catch { }
            });
        }

        // ── Initial cloud profile sync (GamerScore + TotalGames) ─────────────────
        // Upload the freshly-computed GamerScore and current total game count so that
        // friends and Device B see up-to-date values immediately after login.
        if (!isOffline)
        {
            _ = Task.Run(async () =>
            {
                try
                {
                    int totalPlaytime = _library.Sum(g => g.PlaytimeMinutes);
                    var gs = Models.GamerScore.Compute(totalPlaytime, _achievements.Count);
                    // Use the cloud library count — LibraryVm.TotalGames will be accurate after
                    // the UI thread loads it, but since we're on the thread pool we use
                    // _library.Count (cloud games) as the reliable base count.  The full count
                    // (cloud + local + roms + repacks) is updated again at the next session end.
                    int totalGames = _library.Count;
                    await _client.UpdateProfileAsync(gamerScore: gs.Total, totalGames: totalGames)
                                 .ConfigureAwait(false);
                }
                catch { }
            });
        }

        if (!isOffline)
        {
            // Asynchronously enrich library games with cover/desc/trailer from Games.Database.
            _ = Task.Run(() => EnrichLibraryFromDatabaseAsync(library));

            // Pre-fetch cover art for the unified My Games cards (scanner may already
            // have found games before login, so enrich what's there right away).
            _ = EnrichMyGamesListAsync();

            // Enrich cover art for any dashboard "Continue Playing" cards that are
            // activity-only or cloud cards without covers yet.
            _ = EnrichDashboardCoversAsync();

            // Start background message polling (checks for new DMs every 60 seconds)
            StartMessagePolling();
        }

        ShowLogin = false;
        ShowMain  = true;
        ActivePage = "dashboard";
        OpenFirstRunSetupIfNeeded();
        DevLogService.Log("[MainViewModel] Login flow complete — showing dashboard.");

        // Launch any enabled startup apps (Settings › System › Startup)
        RunStartupApps();
    }

    private async Task SyncWatchdogRecoveriesAsync(string username,
        List<(string Path, PlaytimeWatchdog.Recovery Recovery)> recoveries)
    {
        foreach (var (path, recovery) in recoveries)
        {
            try
            {
                if (!string.Equals(_client.LoggedInUser, username, StringComparison.OrdinalIgnoreCase))
                    return;
                var token = _client.Token;
                if (string.IsNullOrWhiteSpace(token)) return;
                await PlaytimeWatchdog.SyncAsync(Services.BackendApiService.BackendUrl ?? "http://localhost:3000",
                    token, recovery).ConfigureAwait(false);
                System.IO.File.Delete(path);
            }
            catch (Exception ex)
            {
                DevLogService.Log($"[Playtime] Watchdog sync failed for '{recovery.Title}': {ex.Message}");
                System.Diagnostics.Debug.WriteLine($"[Playtime] Watchdog sync failed: {ex.Message}");
            }
        }
    }

    private void OpenFirstRunSetupIfNeeded()
    {
        if (!SettingsVm.ShowFirstRunSetupBanner)
            return;

        FirstRunVm.ThemeChosen = () => (Avalonia.Application.Current as App)?.ApplyDesignTheme(Services.AppSettingsService.Load().DesignTheme);
        FirstRunVm.Completed = () =>
        {
            ShowFirstRun = false;
            SettingsVm.Load();
            SettingsVm.ShowFirstRunSetupBanner = false;
        };
        ShowFirstRun = true;
        DevLogService.Log("[MainViewModel] First run detected — showing the first-run setup flow.");
    }

    /// <summary>
    /// Launches all enabled startup apps configured in Settings › System › Startup.
    /// Called once after the user successfully logs in.
    /// </summary>
    private static void RunStartupApps()
    {
        try
        {
            var settings = Services.AppSettingsService.Load();
            foreach (var app in settings.StartupApps)
            {
                if (!app.Enabled || string.IsNullOrWhiteSpace(app.Path)) continue;
                try
                {
                    var psi = new System.Diagnostics.ProcessStartInfo
                    {
                        FileName        = app.Path,
                        UseShellExecute = true,
                        WorkingDirectory = System.IO.Path.GetDirectoryName(app.Path) ?? "",
                    };
                    if (!string.IsNullOrWhiteSpace(app.Arguments))
                        psi.Arguments = app.Arguments;
                    System.Diagnostics.Process.Start(psi);
                }
                catch { /* best-effort: skip apps that cannot be found or started */ }
            }
        }
        catch { /* best-effort */ }
    }

    /// <summary>
    /// Called when a game session is saved locally.  Pushes the session to the
    /// cloud activity log and immediately updates the game's playtime in games.json
    /// so other devices see the new data on their next sync tick without waiting for
    /// activity-log aggregation.
    /// </summary>
    private void OnSessionSaved(Models.PlaySession session)
    {
        _ = Task.Run(async () =>
        {
            try
            {
                if (!DateTime.TryParse(session.StartedAt, null,
                        System.Globalization.DateTimeStyles.RoundtripKind, out var start))
                    start = DateTime.UtcNow;
                if (!DateTime.TryParse(session.EndedAt, null,
                        System.Globalization.DateTimeStyles.RoundtripKind, out var end))
                    end = DateTime.UtcNow;

                // Look up the TitleId and current accumulated playtime from the cloud library
                // so the activity entry is correctly associated with Switch / PS3 / Xbox 360 games.
                var libraryGame = _library.FirstOrDefault(g =>
                    string.Equals(g.Platform, session.Platform, StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(g.Title,    session.Title,    StringComparison.OrdinalIgnoreCase));

                string? titleId = libraryGame?.TitleId;

                // 1. Log to activity.json — the authoritative session history.
                await _client.LogActivityAsync(
                    session.Platform, session.Title, titleId,
                    start, end, session.Minutes).ConfigureAwait(false);

                // 2. Update games.json with the new accumulated playtime so other devices
                //    see the change on their next periodic sync without needing to aggregate
                //    the full activity log first.
                // For cloud library games: use the in-memory total (already incremented by
                //   FinaliseSession → UpdateLibraryEntry).
                // For local-only ROMs not yet in the cloud library: read the true accumulated
                //   total from local sessions so we don't just send this session's duration.
                int newTotal = libraryGame != null
                    ? libraryGame.PlaytimeMinutes
                    : PlaytimeService.GetTotalMinutes(session.Platform, session.Title);

                await _client.UpdateGamePlaytimeAsync(
                    session.Platform, session.Title,
                    newTotal, end.ToString("o")).ConfigureAwait(false);

                System.Diagnostics.Debug.WriteLine(
                    $"[Playtime] Synced '{session.Title}' ({session.Platform}) " +
                    $"{session.Minutes} min to cloud (total {newTotal} min).");
            }
            catch (Exception ex)
            {
                System.Diagnostics.Debug.WriteLine(
                    $"[Playtime] Failed to sync session to cloud: {ex.Message}");
            }
        });
    }

    /// <summary>
    /// Fetches the user's full activity log from the cloud, calculates per-game
    /// playtime totals, and applies them to the in-memory library.  The cloud is
    /// the source of truth so the same totals appear on any device the user logs
    /// in from.
    /// </summary>
    private async Task ApplyCloudPlaytimeAsync(List<Game> library)
    {
        DevLogService.Log("[Playtime] Fetching cloud activity log…");
        try
        {
            var activity = await _client.GetActivityAsync().ConfigureAwait(false);
            if (activity.Count == 0)
            {
                DevLogService.Log("[Playtime] Cloud activity log is empty — no playtime to apply.");
                // Still refresh the dashboard so any library changes (new games, etc.) are
                // reflected with correct (zero) playtime rather than stale data.
                // Use Background priority so that input events (controller, keyboard) are
                // not blocked while the dashboard rebuilds its ObservableCollections.
                ScheduleDashboardReload();
                return;
            }
            DevLogService.Log($"[Playtime] Cloud activity log has {activity.Count} entries.");

            // Populate the cloud playtime cache in PlaytimeService so that local ROM cards
            // (which may not be in the cloud library) also reflect cross-device sessions.
            PlaytimeService.SetCloudTotals(activity);

            // Aggregate cloud minutes per (platform, title)
            var totals = activity
                .GroupBy(a => $"{a.Platform.ToLowerInvariant()}||{a.GameTitle.ToLowerInvariant()}")
                .ToDictionary(
                    g => g.Key,
                    g => (TotalMinutes: g.Sum(a => a.MinutesPlayed),
                          LastPlayed:   g.Max(a => a.SessionEnd ?? a.LoggedAt)));

            foreach (var game in library)
            {
                var key = $"{game.Platform.ToLowerInvariant()}||{game.Title.ToLowerInvariant()}";
                if (totals.TryGetValue(key, out var agg) && agg.TotalMinutes > 0)
                {
                    game.PlaytimeMinutes = agg.TotalMinutes;
                    if (!string.IsNullOrEmpty(agg.LastPlayed))
                        game.LastPlayedAt = agg.LastPlayed;
                }
            }

            // Always refresh the dashboard so cross-device playtime is shown immediately,
            // including local ROM cards that now have cloud playtime via the cache above.
            System.Diagnostics.Debug.WriteLine(
                "[Playtime] Applied cloud playtime totals to library and cache.");
            DevLogService.Log("[Playtime] Applied cloud playtime totals to library and cache.");
            // Use Background priority so input events (controller / keyboard) are never
            // blocked by the synchronous ObservableCollection rebuilds inside Load().
            ScheduleDashboardReload();
            Avalonia.Threading.Dispatcher.UIThread.Post(() => LibraryVm.Load(library),
                Avalonia.Threading.DispatcherPriority.Background);
        }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine(
                $"[Playtime] Failed to load cloud activity: {ex.Message}");
            DevLogService.Log($"[Playtime] Failed to load cloud activity: {ex.GetType().Name}: {ex.Message}");
        }
    }

    /// <summary>
    /// Replays queued offline mutations (AddGame / RemoveGame) against the live
    /// backend once the user is back online.  Runs silently in the background.
    /// </summary>
    private async Task FlushPendingChangesAsync(string username)
    {
        if (!_pendingChanges.HasPending(username)) return;

        var changes = _pendingChanges.GetAll(username);
        System.Diagnostics.Debug.WriteLine(
            $"[PendingChanges] Flushing {changes.Count} offline change(s) for '{username}'.");

        bool allOk = true;
        foreach (var change in changes)
        {
            try
            {
                switch (change.Kind)
                {
                    case Services.PendingChangeKind.AddGame when change.GameData != null:
                        await _client.AddGameAsync(change.GameData);
                        System.Diagnostics.Debug.WriteLine(
                            $"[PendingChanges] Synced AddGame '{change.GameData.Title}'.");
                        break;

                    case Services.PendingChangeKind.RemoveGame
                        when change.Platform != null && change.Title != null:
                        await _client.RemoveGameAsync(change.Platform, change.Title);
                        System.Diagnostics.Debug.WriteLine(
                            $"[PendingChanges] Synced RemoveGame '{change.Title}'.");
                        break;

                    case Services.PendingChangeKind.SaveAchievement
                        when change.Platform != null &&
                             change.Title != null &&
                             change.AchievementId != null &&
                             change.AchievementName != null:
                        await _client.LogAchievementUnlockAsync(
                            change.Platform,
                            change.Title,
                            change.TitleId,
                            change.AchievementName,
                            change.AchievementIconUrl);
                        await _client.SaveAchievementAsync(
                            change.Platform,
                            change.Title,
                            change.TitleId,
                            change.AchievementId,
                            change.AchievementName,
                            change.AchievementDescription,
                            change.UnlockedAt);
                        _ = _client.WriteSyncSignalAsync();
                        System.Diagnostics.Debug.WriteLine(
                            $"[PendingChanges] Synced SaveAchievement '{change.AchievementName}' in '{change.Title}'.");
                        break;
                }
            }
            catch (Exception ex)
            {
                System.Diagnostics.Debug.WriteLine(
                    $"[PendingChanges] Failed to sync change ({change.Kind}): {ex.Message}");
                allOk = false;
            }
        }

        if (allOk)
        {
            _pendingChanges.Clear(username);
            System.Diagnostics.Debug.WriteLine(
                $"[PendingChanges] All changes synced and queue cleared for '{username}'.");
        }
    }

    /// <summary>
    /// Refreshes the dashboard's "Continue Playing" local games section after
    /// the scanner detects new ROMs or local games.
    /// </summary>
    private void RefreshDashboardLocalGames()
    {
        if (!ShowMain) return; // not logged in yet
        ScheduleDashboardReload();
    }

    private CancellationTokenSource? _dashboardReloadCts;

    /// <summary>
    /// Coalesces bursts of dashboard refresh requests (scanner, cloud playtime, enrichment).
    /// Each request supersedes the previous one (trailing-edge debounce), so a stream of scanner
    /// updates results in a single rebuild that reflects all of them; stale rebuilds are dropped.
    /// Card collection is prepared off the UI thread; only the Load itself runs on the UI thread.
    /// </summary>
    private void ScheduleDashboardReload(int delayMs = 750)
    {
        var cts = new CancellationTokenSource();
        Interlocked.Exchange(ref _dashboardReloadCts, cts)?.Cancel();
        var ct = cts.Token;
        _ = Task.Run(async () =>
        {
            try { if (delayMs > 0) await Task.Delay(delayMs, ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }
            var cards = GetDashboardCards();
            if (ct.IsCancellationRequested) return;
            Avalonia.Threading.Dispatcher.UIThread.Post(() =>
            {
                if (!ct.IsCancellationRequested)
                {
                    DashboardVm.Load(_profile, _library, _achievements, cards);
                    ApplyLocalCovers(DashboardVm.RecentLocalGames);
                }
            }, Avalonia.Threading.DispatcherPriority.Background);
        });
    }

    private string _appliedDashboardDesign = "Default";

    private void ApplyLocalCovers(IEnumerable<LocalGameCardVm> cards)
    {
        var user = _profile?.Username ?? "";
        try
        {
            foreach (var card in cards)
            {
                var cover = LocalCoverService.Get(user, card.Platform, card.Title);
                if (cover != null) card.CoverUrl = cover;
            }
        }
        catch (Exception ex) { DevLogService.Log($"[Cover] Could not load local covers: {ex.Message}"); }
    }

    private static Models.DashboardOptions? LoadDashboardOptions(string design) =>
        Services.AppSettingsService.Load().DashboardOptions.TryGetValue(design, out var o) ? o : null;

    private bool _browserContextKept;

    /// <summary>Opens the browser tied to a game so saved links, walkthroughs and downloads use its name and platform.</summary>
    private void OpenBrowserForGame(string? platform, string? game, string? url = null, bool peek = false)
    {
        BrowserVm.IsPeek = peek;
        BrowserVm.SetContext(platform, game);
        // Over a running game the browser opens in an overlay window (like the quick menu) instead of pulling the launcher forward.
        bool overlay = peek && BrowserOverlayRequested != null && OperatingSystem.IsWindows();
        if (overlay)
        {
            BrowserVm.ApplySettings(Services.AppSettingsService.Load().Browser);
            BrowserVm.EnsureTab();
            IsBrowserOverlay = true;
            BrowserOverlayRequested!(true);
        }
        else
        {
            _browserContextKept = true;
            Navigate("browser");
            _browserContextKept = false;
            if (peek) BringToForegroundRequested?.Invoke();
        }
        if (!string.IsNullOrWhiteSpace(url)) BrowserVm.NewTab(url);
        // No page requested: start on the saved links / favourites list.
        else if (BrowserVm.HasContext && (GameLinksService.ForGame(BrowserVm.ContextPlatform, BrowserVm.ContextGame).Count > 0 || BrowserVm.Settings.Favourites.Count > 0))
            BrowserVm.OpenMenu();
    }

    [RelayCommand]
    private void Navigate(string page)
    {
        DevLogService.Log($"[Navigation] Navigate → '{page}'");
        // Auto-collapse the nav sidebar after a page is selected (console-like)
        IsNavExpanded = false;
        ShowDetail = false;
        bool wasBrowser = ActivePage == "browser";
        ActivePage = page;
        // The library is built at startup and refreshed on every change, so only build here if that hasn't happened yet.
        if (page == "library" && !LibraryVm.HasBuilt)
            LibraryVm.Load(_library);
        if (page == "friends")
            FriendsVm.Load(_client, _profile.Username);
        if (page == "inbox")
            InboxVm.Load(_client, _profile.Username);
        if (page == "profile")
            ProfileVm.Load(_profile, _library, _achievements, _client.IsAdmin);
        if (page == "browser")
        {
            if (!_browserContextKept && !wasBrowser) BrowserVm.SetContext(null, null);
            BrowserVm.ApplySettings(Services.AppSettingsService.Load().Browser);
            BrowserVm.EnsureTab();
        }
        if (page == "media" || page == "music")
        {
            // Movies & TV and Music are separate pages over one shared player.
            if (page == "music") MediaVm.OpenSection("music");
            else if (MediaVm.IsMusicPage) MediaVm.OpenSection("movies");
            MediaVm.EnsureMediaLibraryFresh();
            MediaVm.ResetMediaFocus();
        }
    }

    /// <summary>
    /// Builds the enriched "known unlocked" achievement list for a cloud library game.
    /// Takes the union of <see cref="Game.GameAchievements"/> (cloud-synced, may be empty in
    /// backend mode where <c>GetGameAchievementsAsync</c> returns null) and the global
    /// <see cref="_achievements"/> list filtered by matching platform + title.  This ensures
    /// that the detail view's template-merge step in
    /// <c>FetchAndDisplayAchievementsAsync</c> receives the correct unlocked set even when
    /// <c>game.GameAchievements</c> is null/empty.
    /// Returns <c>null</c> if no unlocked achievements are found so the detail view starts
    /// blank (same behaviour as before when there is genuinely nothing unlocked).
    /// </summary>
    private static bool SameAchievement(Models.Achievement a, Models.Achievement b) =>
        (!string.IsNullOrEmpty(a.AchievementId) && !string.IsNullOrEmpty(b.AchievementId) &&
         string.Equals(a.AchievementId, b.AchievementId, StringComparison.OrdinalIgnoreCase)) ||
        (!string.IsNullOrEmpty(a.Name) && !string.IsNullOrEmpty(b.Name) &&
         string.Equals(a.Name, b.Name, StringComparison.OrdinalIgnoreCase));

    private IEnumerable<string> PerGameAchievementKeys(string platform, long? steamAppId, string? titleId, string title)
    {
        if (steamAppId.HasValue && steamAppId.Value > 0)
            yield return steamAppId.Value.ToString(System.Globalization.CultureInfo.InvariantCulture);
        if (!string.IsNullOrWhiteSpace(titleId)) yield return titleId!;
        if (!string.IsNullOrWhiteSpace(title))   yield return title;
    }

    /// <summary>
    /// Loads the cached FULL achievement list (locked + unlocked) for a game from the local
    /// per-game cache, or null when none exists.
    /// </summary>
    private List<Models.Achievement>? LoadCachedFullAchievements(
        string platform, long? steamAppId, string? titleId, string title)
    {
        var user = _profile?.Username;
        if (string.IsNullOrEmpty(user)) return null;
        foreach (var key in PerGameAchievementKeys(platform, steamAppId, titleId, title))
        {
            try
            {
                string path = GetLocalPerGameAchievementsPath(user, platform, key);
                if (!File.Exists(path)) continue;
                var list = System.Text.Json.JsonSerializer.Deserialize<List<Models.Achievement>>(
                    File.ReadAllText(path),
                    new System.Text.Json.JsonSerializerOptions { PropertyNameCaseInsensitive = true });
                if (list is { Count: > 0 }) return list;
            }
            catch { /* ignore corrupt cache */ }
        }
        return null;
    }

    /// <summary>
    /// Layers the known unlocks (Game OS cloud, cached Steam emu / Steam API) over the cached
    /// full template so the game info card always shows the complete list with unlocks marked.
    /// Falls back to the unlock list alone when no template cache exists.
    /// </summary>
    private List<Models.Achievement>? OverlayUnlocksOnCachedTemplate(
        string platform, long? steamAppId, string? titleId, string title,
        List<Models.Achievement>? unlocked)
    {
        var template = LoadCachedFullAchievements(platform, steamAppId, titleId, title);
        if (template == null) return unlocked;

        foreach (var t in template)
        {
            t.Platform  = platform;
            t.GameTitle = title;
        }
        if (unlocked != null)
        {
            foreach (var u in unlocked.Where(u => !string.IsNullOrEmpty(u.UnlockedAt)))
            {
                var match = template.FirstOrDefault(t => SameAchievement(t, u));
                if (match != null)
                {
                    if (!match.IsUnlocked || string.IsNullOrEmpty(match.UnlockedAt))
                        match.UnlockedAt = u.UnlockedAt;
                    if (string.IsNullOrEmpty(match.IconUrl)) match.IconUrl = u.IconUrl;
                }
                else
                {
                    template.Add(CloneAchievement(u));
                }
            }
        }
        return template;
    }

    /// <summary>Marks a newly-unlocked achievement in the local per-game full-list cache.</summary>
    private void MarkUnlockInCachedTemplate(
        string platform, long? steamAppId, string? titleId, string title,
        Models.Achievement unlock)
    {
        var user = _profile?.Username;
        if (string.IsNullOrEmpty(user)) return;
        foreach (var key in PerGameAchievementKeys(platform, steamAppId, titleId, title))
        {
            try
            {
                string path = GetLocalPerGameAchievementsPath(user, platform, key);
                if (!File.Exists(path)) continue;
                var list = System.Text.Json.JsonSerializer.Deserialize<List<Models.Achievement>>(
                    File.ReadAllText(path),
                    new System.Text.Json.JsonSerializerOptions { PropertyNameCaseInsensitive = true });
                if (list == null) continue;
                var match = list.FirstOrDefault(a => SameAchievement(a, unlock));
                if (match == null || match.IsUnlocked) continue;
                match.UnlockedAt = unlock.UnlockedAt;
                WriteLocalPerGameAchievements(path, list);
            }
            catch { /* best-effort */ }
        }
    }

    private List<Models.Achievement>? BuildKnownUnlockedForGame(Game game)
    {
        var preloadAchs = game.GameAchievements?.Count > 0
            ? game.GameAchievements.ToList()
            : new List<Models.Achievement>();

        foreach (var a in _achievements)
        {
            if (!string.Equals(a.Platform, game.Platform, StringComparison.OrdinalIgnoreCase))
                continue;
            if (!string.Equals(a.GameTitle, game.Title, StringComparison.OrdinalIgnoreCase))
                continue;
            if (string.IsNullOrEmpty(a.UnlockedAt))
                continue;

            bool alreadyPresent = preloadAchs.Any(p =>
                (!string.IsNullOrEmpty(p.AchievementId) && !string.IsNullOrEmpty(a.AchievementId) &&
                 string.Equals(p.AchievementId, a.AchievementId, StringComparison.OrdinalIgnoreCase)) ||
                (!string.IsNullOrEmpty(p.Name) && !string.IsNullOrEmpty(a.Name) &&
                 string.Equals(p.Name, a.Name, StringComparison.OrdinalIgnoreCase)));
            if (!alreadyPresent)
                preloadAchs.Add(a);
        }

        return OverlayUnlocksOnCachedTemplate(
            game.Platform, game.SteamAppId, game.TitleId, game.Title,
            preloadAchs.Count > 0 ? preloadAchs : null);
    }

    private void OpenDetailFromGame(Game game)
    {
        // Only match local PC games when the library game is also a PC game.
        // Without this check, a cloud library entry like "God of War" (PS4) would
        // incorrectly be shown as "installed" if the user has a PC folder called "God of War".
        // Try SteamAppId first (most reliable when the local folder title differs slightly,
        // e.g. "Call of Duty Black Ops III" vs "Call of Duty: Black Ops III").
        LocalGame? localGame = null;
        if (string.Equals(game.Platform, "PC", StringComparison.OrdinalIgnoreCase))
        {
            localGame = (game.SteamAppId > 0
                ? LibraryVm.LocalGames.FirstOrDefault(lg => lg.SteamAppId == game.SteamAppId)
                : null)
                ?? LibraryVm.LocalGames
                    .FirstOrDefault(lg => TitlesLikelyMatch(lg.Title, game.Title));
        }
        LocalRepack? repack = null;
        if (localGame == null && string.Equals(game.Platform, "PC", StringComparison.OrdinalIgnoreCase))
            repack = LibraryVm.ReadyToInstall
                .FirstOrDefault(r => r.Title.Equals(game.Title, StringComparison.OrdinalIgnoreCase))
                ?? LibraryVm.ReadyToInstall
                    .FirstOrDefault(r => Models.PlatformHelper.StripSpecialSymbols(r.Title)
                        .Equals(Models.PlatformHelper.StripSpecialSymbols(game.Title),
                                StringComparison.OrdinalIgnoreCase));

        // For non-PC platforms, check whether a matching ROM is found on a local drive
        // so the detail view shows a Play button even when the game was added to the
        // cloud library manually via the web interface.
        LocalRom? localRom = null;
        if (localGame == null && repack == null &&
            !string.Equals(game.Platform, "PC", StringComparison.OrdinalIgnoreCase))
            localRom = FindMatchingRom(game.Title, game.Platform, game.TitleId);

        DetailVm.LoadFromGame(game, localGame, repack, localRom, BuildKnownUnlockedForGame(game));
        ApplyLibraryCoverToDetail(game.Title, game.Platform);
        ShowDetail = true;

        // Always re-check the cloud so the info page never shows stale unlock state
        // (e.g. an unlock synced from another session since the library was loaded).
        _ = RefreshDetailAchievementsFromCloudAsync(game);

        // Always enrich achievements for non-PC library games: if AchievementsUrl is
        // already set, the function checks !HasAchievements before re-fetching so it's
        // a no-op when achievements already loaded.  This also catches the case where
        // the stored URL is stale or the title has special symbols (™, ®) that differ
        // from the catalog entry.
        if (!string.Equals(game.Platform, "PC", StringComparison.OrdinalIgnoreCase))
            _ = EnrichGameAchievementsAsync(game);

        // For PC Steam games with no achievements in the database, fetch the schema
        // from the Steam API, upload it to the Games.Database, and sync the player's unlocks.
        if (string.Equals(game.Platform, "PC", StringComparison.OrdinalIgnoreCase) &&
            string.IsNullOrEmpty(game.AchievementsUrl) &&
            game.SteamAppId.HasValue && game.SteamAppId.Value > 0)
            _ = TryContributeSteamGameAchievementsAsync((int)game.SteamAppId.Value, game.Title);
    }

    private void OpenDetailFromStoreGame(StoreGame game)
    {
        // Only match local PC games when the store game is also a PC game.
        // Non-PC store games should never show a PC local game as "installed".
        LocalGame? localGame = string.Equals(game.Platform, "PC", StringComparison.OrdinalIgnoreCase)
            ? LibraryVm.LocalGames
                .FirstOrDefault(lg => TitlesLikelyMatch(lg.Title, game.Title))
            : null;
        LocalRepack? repack = null;
        if (localGame == null && string.Equals(game.Platform, "PC", StringComparison.OrdinalIgnoreCase))
            repack = LibraryVm.ReadyToInstall
                .FirstOrDefault(r => r.Title.Equals(game.Title, StringComparison.OrdinalIgnoreCase));

        // For non-PC platforms, check whether a matching ROM is on a local drive
        LocalRom? localRom = null;
        if (localGame == null && repack == null &&
            !string.Equals(game.Platform, "PC", StringComparison.OrdinalIgnoreCase))
            localRom = FindMatchingRom(game.Title, game.Platform, null);

        DetailVm.LoadFromStoreGame(game, localGame, repack, localRom);
        ShowDetail = true;
    }

    private static bool TitlesLikelyMatch(string left, string right)
    {
        if (string.Equals(left, right, StringComparison.OrdinalIgnoreCase))
            return true;

        string leftStripped  = Models.PlatformHelper.StripSpecialSymbols(left);
        string rightStripped = Models.PlatformHelper.StripSpecialSymbols(right);
        if (string.Equals(leftStripped, rightStripped, StringComparison.OrdinalIgnoreCase))
            return true;

        string leftNormalized  = NormalizeGameTitle(leftStripped);
        string rightNormalized = NormalizeGameTitle(rightStripped);
        if (string.Equals(leftNormalized, rightNormalized, StringComparison.OrdinalIgnoreCase))
            return true;

        return string.Equals(
            Models.PlatformHelper.NormalizeTitleForComparison(left),
            Models.PlatformHelper.NormalizeTitleForComparison(right),
            StringComparison.Ordinal);
    }

    /// <summary>
    /// Opens the friend-profile overlay for the specified username.
    /// Fetches the friend's profile and library from the backend, then displays
    /// them in the <see cref="FriendProfileVm"/> overlay — mirroring the web
    /// app navigating to <c>profile.html?user=username</c>.
    /// </summary>
    private void OpenFriendProfile(string friendUsername)
    {
        if (string.IsNullOrEmpty(friendUsername)) return;
        ViewingFriendName  = friendUsername;
        ShowFriendProfile  = true;
        // Mark as friend profile so the email is hidden and activity feed is shown
        FriendProfileVm.IsFriendProfile = true;
        // Load placeholder data immediately, then enrich asynchronously
        FriendProfileVm.LoadPlaceholder(friendUsername);
        _ = LoadFriendProfileAsync(friendUsername);
    }

    [RelayCommand]
    private void CloseFriendProfile()
    {
        ShowFriendProfile = false;
        ViewingFriendName = "";
    }

    /// <summary>
    /// Toggles the Quick Menu overlay (shown by Left Shift + Left Ctrl from the main window).
    /// Refreshes content before showing.
    /// </summary>
    /// <summary>
    /// Achievements to show in the Quick Menu: the detail view's full template when
    /// loaded, otherwise the running/open game's library-cached achievements.
    /// </summary>
    private IReadOnlyList<Achievement> GetQuickMenuAchievements()
    {
        if (DetailVm.Achievements.Count > 0)
            return DetailVm.Achievements.ToList();

        var title = DetailVm.Title;
        var platform = DetailVm.Platform;
        var libEntry = _library?.FirstOrDefault(g =>
            string.Equals(g.Platform, platform, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(g.Title, title, StringComparison.OrdinalIgnoreCase));
        return libEntry?.GameAchievements?.ToList() ?? new List<Achievement>();
    }

    private void RefreshQuickMenuAchievementsLive()
    {
        if (!ShowQuickMenu) return;
        Avalonia.Threading.Dispatcher.UIThread.Post(() =>
        {
            if (ShowQuickMenu)
                QuickMenuVm.UpdateAchievements(GetQuickMenuAchievements());
        },
                Avalonia.Threading.DispatcherPriority.Background);
    }

    private (List<FriendPresenceVm> Online, List<FriendPresenceVm> All) SnapshotFriends()
    {
        FriendPresenceVm ToVm(FriendEntry f) => new()
        {
            Username    = f.Username,
            CurrentGame = f.CurrentGame ?? "",
            Status      = f.Status,
        };
        return (FriendsVm.OnlineFriends.Select(ToVm).ToList(),
                FriendsVm.OnlineFriends.Concat(FriendsVm.OfflineFriends).Select(ToVm).ToList());
    }

    /// <summary>Reloads friends on the UI thread (collections are bound) without blanking them first.</summary>
    private async Task RefreshFriendsAsync(bool updateQuickMenu = false)
    {
        if (!_client.IsAuthenticated) return;
        try
        {
            await Avalonia.Threading.Dispatcher.UIThread.InvokeAsync(() => FriendsVm.RefreshAsync());
            if (updateQuickMenu && ShowQuickMenu)
            {
                var (online, all) = SnapshotFriends();
                await Avalonia.Threading.Dispatcher.UIThread.InvokeAsync(() => QuickMenuVm.UpdateFriends(online, all));
            }
        }
        catch { /* best-effort */ }
    }

    public void ToggleQuickMenu()
    {
        if (ShowQuickMenu)
        {
            ShowQuickMenu = false;
            return;
        }

        var (onlineFriends, allFriends) = SnapshotFriends();
        // The lists are normally warm (loaded at login and refreshed in the background); top them up if stale.
        if (DateTime.UtcNow - FriendsVm.LastLoadedUtc > TimeSpan.FromMinutes(2))
            _ = RefreshFriendsAsync(updateQuickMenu: true);

        // Achievement progress for current game
        var quickMenuAchs = GetQuickMenuAchievements();
        int unlocked = quickMenuAchs.Count(a => a.IsUnlocked);
        int total    = quickMenuAchs.Count;

        int unreadCount = InboxVm.PendingInvites.Count + InboxVm.Conversations.Count;
        string? lastMessage = InboxVm.Conversations
            .OrderByDescending(c => c.LastMessageAt)
            .Select(c => c.LastMessage)
            .FirstOrDefault();

        QuickMenuVm.Refresh(
            currentUsername:       _profile.Username,
            currentGameTitle:      DetailVm.IsGameRunning ? DetailVm.RunningTitle : null,
            currentGamePlatform:   DetailVm.IsGameRunning ? DetailVm.RunningPlatform : null,
            sessionStartedAt:      DetailVm.IsGameRunning
                ? PlaytimeService.GetActiveSessionStart(DetailVm.RunningPlatform, DetailVm.RunningTitle)
                  ?? PlaytimeService.GetAnyActiveSessionStart()
                : null,
            onlineFriends:         onlineFriends,
            allFriends:            allFriends,
            unreadCount:           unreadCount,
            lastMessage:           lastMessage,
            unlockedAchievements:  unlocked,
            totalAchievements:     total,
            achievements:          quickMenuAchs,
            recentGames:           DashboardVm.Ps5RecentGames.ToList(),
            activePageKey:         ActivePage,
            pendingDownloadCount:  LibraryVm.ReadyToInstall.Count,
            quickMenuTheme:        SettingsVm.QuickMenuTheme);

        try { QuickMenuVm.SetNotifications(BuildQuickNotifications()); }
        catch (Exception ex) { DevLogService.Log($"[QuickMenu] Could not load notifications: {ex}"); }
        ShowQuickMenu = true;
        try { AutoAcceptFreshNotification(); }
        catch (Exception ex) { DevLogService.Log($"[QuickMenu] Auto-accept failed: {ex}"); }
    }

    /// <summary>
    /// Converts the current FriendsVm friend lists into <see cref="FriendPresenceVm"/> objects
    /// and pushes them into the dashboard so the Friends section shows live data.
    /// Safe to call from any thread; dispatches to the UI thread if needed.
    /// </summary>
    private void _PushFriendsToDashboard()
    {
        var allFriends = FriendsVm.OnlineFriends
            .Concat(FriendsVm.OfflineFriends)
            .Select(f => new FriendPresenceVm
            {
                Username    = f.Username,
                CurrentGame = f.CurrentGame ?? "",
                Status      = f.Status,
            })
            .ToList();

        if (Avalonia.Threading.Dispatcher.UIThread.CheckAccess())
            DashboardVm.UpdateFriends(allFriends);
        else
            Avalonia.Threading.Dispatcher.UIThread.Post(() => DashboardVm.UpdateFriends(allFriends),
                Avalonia.Threading.DispatcherPriority.Background);
    }

    private static void SendMediaPrevious()
    {
        if (!OperatingSystem.IsWindows()) return;
        try { Services.NativeMethods.SendMediaKey(Services.NativeMethods.VK_MEDIA_PREV_TRACK); }
        catch { }
    }

    private static void SendMediaPlayPause()
    {
        if (!OperatingSystem.IsWindows()) return;
        try { Services.NativeMethods.SendMediaKey(Services.NativeMethods.VK_MEDIA_PLAY_PAUSE); }
        catch { }
    }

    private static void SendMediaNext()
    {
        if (!OperatingSystem.IsWindows()) return;
        try { Services.NativeMethods.SendMediaKey(Services.NativeMethods.VK_MEDIA_NEXT_TRACK); }
        catch { }
    }

    private void NotifyLaunchIntegrations(AppSettings settings)
    {
        if (!settings.NotifyExophaseStatus)
            return;

        if (string.IsNullOrWhiteSpace(DetailVm.ExophaseUrl))
        {
            NotificationService.ShowDeveloperNotification("Exophase", "Url Not Found");
            return;
        }

        NotificationService.ShowDeveloperNotification("Exophase", "Url Found");
        if (!string.IsNullOrWhiteSpace(settings.ExophaseProfileId))
            NotificationService.ShowDeveloperNotification("Exophase", "Scrapping Ach in bg");
    }

    private async Task LoadFriendProfileAsync(string friendUsername)
    {
        try
        {
            var profile  = await _client.GetFriendProfileAsync(friendUsername) ?? new UserProfile { Username = friendUsername };
            var games    = await _client.GetFriendGamesAsync(friendUsername);
            Avalonia.Threading.Dispatcher.UIThread.Post(() =>
            {
                FriendProfileVm.Load(profile, games, new List<Achievement>(), false);
                FriendProfileVm.LoadFriendActivity(games);
            },
                Avalonia.Threading.DispatcherPriority.Background);
        }
        catch { /* best-effort — placeholder already visible */ }
    }

    private void OpenDetailFromLocalRom(LocalRom rom)
    {
        // Show ROM info immediately so the UI is responsive
        DetailVm.LoadFromLocalRom(rom);
        ShowDetail = true;

        // Pre-populate the user's already-unlocked achievements from the in-memory list so
        // that FetchAndDisplayAchievementsAsync (called during enrichment) can merge their
        // unlock state into the full achievement template fetched from the Games.Database.
        // Without this, Achievements is empty at enrichment time and all achievements appear
        // locked even though the user has earned some (stored in cloud and _achievements).
        var unlockedAchievements = _achievements
            .Where(a => string.Equals(a.Platform,   rom.Platform, StringComparison.OrdinalIgnoreCase) &&
                        string.Equals(a.GameTitle,  rom.Title,    StringComparison.OrdinalIgnoreCase))
            .ToList();
        if (unlockedAchievements.Count > 0)
            DetailVm.PopulateAchievements(unlockedAchievements);

        // Asynchronously enrich with cover art / description / screenshots / achievements
        // from the platform-specific Games.Database (PS3, Switch, Xbox 360, etc.)
        // Pass TitleID for precise matching of PS3/PS4/Switch folder-named ROMs.
        _ = EnrichLocalGameDetailAsync(rom.Title, rom.Platform, rom.TitleId);
    }

    private void OpenDetailFromLocalGame(LocalGame game)
    {
        // Look up the matching cloud library entry to use its accumulated playtime
        // (which includes Steam API data) as a floor. This ensures the detail view
        // shows the correct playtime even when the local folder name differs from the
        // Steam API title (e.g. "Call of Duty Black Ops III" vs "Call of Duty: Black Ops III").
        int cloudPlaytime = 0;
        var cloudGame = game.SteamAppId > 0
            ? _library.FirstOrDefault(g => g.SteamAppId == game.SteamAppId)
              ?? _library.FirstOrDefault(g =>
                    string.Equals(g.Title, game.Title, StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(g.Platform, "PC", StringComparison.OrdinalIgnoreCase))
            : _library.FirstOrDefault(g =>
                    string.Equals(g.Title, game.Title, StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(g.Platform, "PC", StringComparison.OrdinalIgnoreCase));
        cloudPlaytime = cloudGame?.PlaytimeMinutes ?? 0;

        // Show basic info immediately so the UI is responsive
        DetailVm.LoadFromLocalGame(game, cloudPlaytime);
        ShowDetail = true;

        // Pre-populate the user's already-unlocked achievements from the cloud library
        // entry (or the global achievements list) so they survive the async template
        // re-fetch in EnrichLocalGameDetailAsync — mirrors what OpenDetailFromLocalRom
        // does for ROM platforms.
        //
        // Use a union of cloudGame.GameAchievements AND the global _achievements list so
        // that unlocks stored under either the local folder name or an enriched title are
        // included.  Without the union, a title mismatch (e.g. "Deadpool" vs "Deadpool™")
        // causes the 5th achievement to be silently dropped from the preload.
        List<Models.Achievement> preloadAchs;
        if (cloudGame != null)
        {
            // Start from the library entry's accumulated set (template-matched, cloud-synced).
            preloadAchs = cloudGame.GameAchievements?.Count > 0
                ? cloudGame.GameAchievements.ToList()
                : new List<Models.Achievement>();

            // Supplement with _achievements that match either the local folder name or
            // the library's canonical title, deduplicating by AchievementId / Name.
            foreach (var a in _achievements)
            {
                if (!string.Equals(a.Platform, "PC", StringComparison.OrdinalIgnoreCase))
                    continue;
                if (!string.Equals(a.GameTitle, game.Title, StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(a.GameTitle, cloudGame.Title, StringComparison.OrdinalIgnoreCase))
                    continue;
                if (string.IsNullOrEmpty(a.UnlockedAt))
                    continue;

                bool alreadyPresent = preloadAchs.Any(p =>
                    (!string.IsNullOrEmpty(p.AchievementId) && !string.IsNullOrEmpty(a.AchievementId) &&
                     string.Equals(p.AchievementId, a.AchievementId, StringComparison.OrdinalIgnoreCase)) ||
                    (!string.IsNullOrEmpty(p.Name) && !string.IsNullOrEmpty(a.Name) &&
                     string.Equals(p.Name, a.Name, StringComparison.OrdinalIgnoreCase)));
                if (!alreadyPresent)
                    preloadAchs.Add(a);
            }
        }
        else
        {
            preloadAchs = _achievements
                .Where(a => string.Equals(a.Platform, "PC", StringComparison.OrdinalIgnoreCase) &&
                            string.Equals(a.GameTitle, game.Title, StringComparison.OrdinalIgnoreCase) &&
                            !string.IsNullOrEmpty(a.UnlockedAt))
                .ToList<Models.Achievement>();
        }

        var fullAchs = OverlayUnlocksOnCachedTemplate(
            "PC", cloudGame?.SteamAppId ?? game.SteamAppId, cloudGame?.TitleId, cloudGame?.Title ?? game.Title,
            preloadAchs.Count > 0 ? preloadAchs : null);
        if (fullAchs is { Count: > 0 })
            DetailVm.PopulateAchievements(fullAchs);

        // Asynchronously enrich with cover/description/trailer from Games.Database
        _ = EnrichLocalGameDetailAsync(game.Title, "PC", steamAppId: game.SteamAppId);
    }

    private void OpenDetailFromLocalRepack(LocalRepack repack)
    {
        // Show repack info immediately so the UI is responsive
        DetailVm.LoadFromLocalRepack(repack);
        ShowDetail = true;

        // Asynchronously enrich with real cover art / description / screenshots
        // from the Games.Database — same enrichment as installed local games.
        // StripRepackMarkers is applied inside EnrichLocalGameDetailAsync via
        // FindDatabaseGame, so "[FitGirl Repack]" suffixes are stripped automatically.
        _ = EnrichLocalGameDetailAsync(repack.Title, "PC");
    }

    /// <summary>
    /// Returns a snapshot of the unified My Games card list used to populate the
    /// dashboard "Continue Playing" section and the Recent Achievements game list.
    /// Extracted into a helper to avoid duplicating the same LINQ chain at every call site.
    /// </summary>
    private List<LocalGameCardVm> GetDashboardCards()
    {
        var byKey = LibraryVm.GetMyGameCardsDictionary();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var cards = new List<LocalGameCardVm>();
        foreach (var (title, platform, _) in LibraryVm.GetMyGameSources())
        {
            string key = $"{platform.ToLowerInvariant()}||{title.ToLowerInvariant()}";
            if (seen.Add(key) && byKey.TryGetValue(key, out var card)) cards.Add(card);
        }
        return cards;
    }

    /// <summary>
    /// Opens the detail overlay for a card from the unified "My Games" section.
    /// Routes to the correct Load* method based on the card's source type, then
    /// enriches with real cover art / description / trailer / achievements from
    /// the Games.Database — the same data the website shows.
    /// </summary>
    /// <summary>
    /// After a Steam game closes, asks the Steam Web API for its playtime (Steam publishes it shortly after exit) and merges
    /// it with the locally tracked sessions, then pushes the merged total to the account.
    /// </summary>
    private async Task ReconcileSteamPlaytimeAsync(string platform, string title)
    {
        try
        {
            var s = Services.AppSettingsService.Load();
            var user = _profile?.Username;
            if (!s.EnableSteamSync || string.IsNullOrWhiteSpace(user)
                || string.IsNullOrWhiteSpace(s.SteamApiKey) || string.IsNullOrWhiteSpace(s.SteamUserId)) return;
            var game = _library.FirstOrDefault(g => string.Equals(g.Title, title, StringComparison.OrdinalIgnoreCase)
                && string.Equals(g.Platform, platform, StringComparison.OrdinalIgnoreCase));
            if (game?.SteamAppId is not > 0) return;

            await Task.Delay(TimeSpan.FromSeconds(20)).ConfigureAwait(false);
            var owned = await Services.SteamGameImportService.FetchAndSaveAsync(s.SteamApiKey, s.SteamUserId, user)
                .ConfigureAwait(false);
            var steam = owned.FirstOrDefault(o => o.AppId == game.SteamAppId);
            if (steam == null || steam.PlaytimeMinutes <= 0) return;

            int before = PlaytimeService.GetTotalMinutes(platform, title);
            PlaytimeService.MergeExternalMinutes(platform, title, steam.PlaytimeMinutes, _library);
            int total = PlaytimeService.GetTotalMinutes(platform, title);
            if (total <= before) return;
            await _client.UpdateGamePlaytimeAsync(platform, title, total, DateTime.UtcNow.ToString("o")).ConfigureAwait(false);
        }
        catch (Exception ex) { DevLogService.Log($"[Playtime] Steam reconcile failed for '{title}': {ex.Message}"); }
    }

    private void OpenDetailFromMyGameCard(LocalGameCardVm card)
    {
        if (card.SourceGame != null)
        {
            OpenDetailFromLocalGame(card.SourceGame);
        }
        else if (card.SourceRepack != null)
        {
            OpenDetailFromLocalRepack(card.SourceRepack);
        }
        else if (card.SourceRom != null)
        {
            OpenDetailFromLocalRom(card.SourceRom);
        }
        else if (card.SourceCloudGame != null)
        {
            // Cloud library game shown in "Continue Playing" — open via standard cloud detail flow
            OpenDetailFromGame(card.SourceCloudGame);
        }
        DetailVm.SetOwnedStores(card.Stores);
    }

    /// <summary>
    /// Launches the game for the given card directly (no detail overlay shown).
    /// Used by the "Continue Playing" hero button on the dashboard to skip the
    /// detail screen and start the last-played game immediately.
    /// </summary>
    private void LaunchFromCard(LocalGameCardVm card)
    {
        // Load the detail VM in background (no ShowDetail = true) then trigger launch.
        if (card.SourceGame != null)
        {
            int cloudPlaytime = _library.FirstOrDefault(g =>
                (card.SourceGame.SteamAppId > 0 && g.SteamAppId == card.SourceGame.SteamAppId) ||
                (string.Equals(g.Title, card.SourceGame.Title, StringComparison.OrdinalIgnoreCase) &&
                 string.Equals(g.Platform, "PC", StringComparison.OrdinalIgnoreCase)))
                ?.PlaytimeMinutes ?? 0;
            DetailVm.LoadFromLocalGame(card.SourceGame, cloudPlaytime);
        }

        else if (card.SourceRom != null)
        {
            DetailVm.LoadFromLocalRom(card.SourceRom);
        }
        else if (card.SourceRepack != null)
        {
            // Repacks are not yet installed — fall back to opening the detail overlay so
            // the user can select an install location.
            OpenDetailFromLocalRepack(card.SourceRepack);
            return;
        }
        else if (card.SourceCloudGame != null)
        {
            // Find the matching local copy (if any) so the detail VM has IsInstalled = true.
            // Try SteamAppId first so games whose local folder title differs slightly (e.g.
            // "Call of Duty Black Ops III" vs "Call of Duty: Black Ops III") are still found.
            var cg = card.SourceCloudGame;
            var localGame = (cg.SteamAppId > 0
                ? LibraryVm.LocalGames.FirstOrDefault(lg => lg.SteamAppId == cg.SteamAppId)
                : null)
                ?? LibraryVm.LocalGames
                    .FirstOrDefault(lg => lg.Title.Equals(cg.Title, StringComparison.OrdinalIgnoreCase));
            var repack = localGame == null
                ? LibraryVm.ReadyToInstall
                    .FirstOrDefault(r => r.Title.Equals(cg.Title, StringComparison.OrdinalIgnoreCase))
                : null;
            var localRom = localGame == null && repack == null
                ? FindMatchingRom(cg.Title, cg.Platform, cg.TitleId)
                : null;
            DetailVm.LoadFromGame(cg, localGame, repack, localRom, BuildKnownUnlockedForGame(cg));
        }
        else
        {
            return;
        }

        // Launch immediately without showing the overlay
        if (DetailVm.IsInstalled)
            DetailVm.LaunchGameCommand.Execute(null);
        else
        {
            // Game is not installed — open detail so user can install it
            ShowDetail = true;
        }
    }

    /// <summary>
    /// Finds the first local ROM that matches the given title/platform/titleId combination.
    /// Used to detect whether a cloud library game (added via web) is also present as a
    /// ROM file on a local drive, so the detail view can show a Play button.
    /// </summary>
    private LocalRom? FindMatchingRom(string title, string platform, string? titleId)
    {
        string normalizedPlatform = Models.PlatformHelper.NormalizePlatform(platform);
        return LibraryVm.LocalRoms.FirstOrDefault(r =>
            string.Equals(r.Platform, normalizedPlatform, StringComparison.OrdinalIgnoreCase) &&
            (// 1. TitleID match (most precise — PS3/PS4/Switch folder-based ROMs)
             (!string.IsNullOrEmpty(titleId) &&
              string.Equals(r.TitleId, titleId, StringComparison.OrdinalIgnoreCase)) ||
             // 2. Exact title match
             string.Equals(r.Title, title, StringComparison.OrdinalIgnoreCase) ||
             // 3. Fuzzy match stripping trademark/copyright symbols
             string.Equals(
                 Models.PlatformHelper.StripSpecialSymbols(r.Title),
                 Models.PlatformHelper.StripSpecialSymbols(title),
                 StringComparison.OrdinalIgnoreCase) ||
             // 4. Fuzzy canonical title key match
             string.Equals(
                 Models.PlatformHelper.NormalizeTitleForComparison(r.Title),
                 Models.PlatformHelper.NormalizeTitleForComparison(title),
                 StringComparison.Ordinal)));
    }

    /// <summary>
    /// Looks up <paramref name="game"/>'s achievements URL in the Games.Database and,
    /// if found, stores it on the game object and triggers achievement loading in the
    /// currently-open detail panel (if it's still showing this game).
    /// Called when a non-PC cloud library game is opened and its AchievementsUrl is empty —
    /// this covers games that were added before achievementsUrl was stored in the library.
    /// </summary>
    private async Task EnrichGameAchievementsAsync(Game game)
    {
        try
        {
            string strippedTitle = Models.PlatformHelper.StripSpecialSymbols(game.Title);

            // 1. Instant fallback: check the in-memory store catalog first (no network needed).
            //    This covers library games whose title has special symbols (e.g. "Mario Kart™ 8
            //    Deluxe") but whose catalog entry is keyed on the plain name.
            string? achievementsUrl = GameCatalog.Store
                .FirstOrDefault(s =>
                    string.Equals(s.Platform, game.Platform, StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(
                        Models.PlatformHelper.StripSpecialSymbols(s.Title),
                        strippedTitle,
                        StringComparison.OrdinalIgnoreCase))
                ?.AchievementsUrl;

            // 2. Network fallback: fetch the platform database if the catalog didn't have a URL.
            if (string.IsNullOrEmpty(achievementsUrl))
            {
                var dbGames = await GameOsClient.FetchGamesDatabaseAsync(game.Platform);
                var dbGame  = FindDatabaseGame(dbGames, game.Title, game.TitleId);
                achievementsUrl = dbGame?.AchievementsUrl;
            }

            if (string.IsNullOrEmpty(achievementsUrl)) return;

            // Persist for future opens within this session
            if (string.IsNullOrEmpty(game.AchievementsUrl))
                game.AchievementsUrl = achievementsUrl;

            // If the detail panel is still showing this game, fetch the full achievement
            // template so the complete list is shown (not just previously cached unlocks).
            // Pass unlocked achievements so their state is merged into the template.
            // Use StripSpecialSymbols so "Mario Kart™ 8 Deluxe" matches "Mario Kart 8 Deluxe".
            string url = achievementsUrl;
            Avalonia.Threading.Dispatcher.UIThread.Post(() =>
            {
                if (string.Equals(
                        Models.PlatformHelper.StripSpecialSymbols(DetailVm.Title),
                        strippedTitle,
                        StringComparison.OrdinalIgnoreCase))
                {
                    var knownUnlocked = DetailVm.Achievements.Where(a => a.IsUnlocked).ToList();
                    _ = DetailVm.FetchAndDisplayAchievementsAsync(
                        url,
                        knownUnlocked.Count > 0 ? knownUnlocked : null);
                }
            },
                Avalonia.Threading.DispatcherPriority.Background);
        }
        catch { /* best-effort */ }
    }


    /// <summary>
    /// Updates the <see cref="LocalGameCardVm.AchievementLabel"/> on all My Games cards
    /// using the in-memory <c>_achievements</c> list loaded at login.
    /// Called on the UI thread (already inside <c>Dispatcher.UIThread.Post</c>) after each
    /// My Games rebuild so the achievement count appears without waiting for the cloud.
    /// </summary>
    private async Task RefreshMyGamesAchievementLabelsAsync()
    {
        if (_achievements.Count == 0) return;

        var achievementSnapshot = _achievements
            .Where(a => !string.IsNullOrEmpty(a.UnlockedAt))
            .Select(CloneAchievement)
            .ToList();
        if (achievementSnapshot.Count == 0) return;

        // Fetch both sources and the O(1) card-lookup dictionary in one UI-thread round-trip.
        var (sources, cardDict) = await Avalonia.Threading.Dispatcher.UIThread
            .InvokeAsync(() => (
                LibraryVm.GetMyGameSources().ToList(),
                LibraryVm.GetMyGameCardsDictionary()));
        if (sources.Count == 0) return;

        var unlockCounts = achievementSnapshot
            .GroupBy(a => $"{a.Platform.ToLowerInvariant()}||{a.GameTitle.ToLowerInvariant()}")
            .ToDictionary(g => g.Key, g => g.Count(), StringComparer.OrdinalIgnoreCase);

        var totals = await Task.Run(() =>
        {
            var map = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            foreach (var source in sources)
            {
                string key = BuildAchievementTotalCacheKey(source.Platform, source.TitleId, source.Title);
                if (!map.ContainsKey(key))
                    map[key] = GetCachedAchievementTotalCached(source.Platform, source.TitleId, source.Title);
            }
            return map;
        }).ConfigureAwait(false);

        Avalonia.Threading.Dispatcher.UIThread.Post(() =>
        {
            foreach (var source in sources)
            {
                // O(1) lookup using the pre-built dictionary instead of O(n) linear search.
                string lookupKey = $"{source.Platform.ToLowerInvariant()}||{source.Title.ToLowerInvariant()}";
                if (!cardDict.TryGetValue(lookupKey, out var card)) continue;

                totals.TryGetValue(
                    BuildAchievementTotalCacheKey(source.Platform, source.TitleId, source.Title),
                    out int cachedTotal);

                string unlockKey = $"{source.Platform.ToLowerInvariant()}||{source.Title.ToLowerInvariant()}";
                unlockCounts.TryGetValue(unlockKey, out int globalUnlocked);

                if (card.SourceCloudGame?.GameAchievements?.Count > 0)
                {
                    int templateUnlocked = card.SourceCloudGame.GameAchievements.Count(a => a.IsUnlocked);
                    int templateTotal = card.SourceCloudGame.TotalAchievements > 0
                        ? card.SourceCloudGame.TotalAchievements
                        : card.SourceCloudGame.GameAchievements.Count;
                    int total = Math.Max(cachedTotal, templateTotal);
                    int unlocked = Math.Max(globalUnlocked, templateUnlocked);
                    card.AchievementLabel = total > 0
                        ? $"🏆 {unlocked} / {total}"
                        : (unlocked > 0 ? $"🏆 {unlocked}" : "");
                    continue;
                }

                if (globalUnlocked > 0)
                    card.AchievementLabel = cachedTotal > 0 ? $"🏆 {globalUnlocked} / {cachedTotal}" : $"🏆 {globalUnlocked}";
                else if (cachedTotal > 0)
                    card.AchievementLabel = $"🏆 0 / {cachedTotal}";
                else
                    card.AchievementLabel = "";
            }
        },
                Avalonia.Threading.DispatcherPriority.Background);
    }

    private int GetCachedAchievementTotal(string platform, string? titleId, string title)
    {
        try
        {
            string? path = _metadataCache.GetCachedAchievementsPath(platform, titleId, title);
            if (string.IsNullOrEmpty(path) || !File.Exists(path)) return 0;

            using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(path));
            var root = doc.RootElement;
            if (root.ValueKind == System.Text.Json.JsonValueKind.Array)
                return root.GetArrayLength();
            if (root.ValueKind == System.Text.Json.JsonValueKind.Object)
            {
                if (root.TryGetProperty("achievements", out var achievements) &&
                    achievements.ValueKind == System.Text.Json.JsonValueKind.Array)
                    return achievements.GetArrayLength();
                if (root.TryGetProperty("Items", out var items) &&
                    items.ValueKind == System.Text.Json.JsonValueKind.Array)
                    return items.GetArrayLength();
            }
        }
        catch { }
        return 0;
    }

    private int GetCachedAchievementTotalCached(string platform, string? titleId, string title)
    {
        string cacheKey = BuildAchievementTotalCacheKey(platform, titleId, title);
        if (_achievementTotalCache.TryGetValue(cacheKey, out int cached))
            return cached;

        int total = GetCachedAchievementTotal(platform, titleId, title);
        if (total > 0)
            _achievementTotalCache[cacheKey] = total;
        return total;
    }

    private void SetCachedAchievementTotal(string platform, string? titleId, string title, int total)
    {
        if (total <= 0) return;
        _achievementTotalCache[BuildAchievementTotalCacheKey(platform, titleId, title)] = total;
    }

    private static string BuildAchievementTotalCacheKey(string platform, string? titleId, string title)
        => $"{platform.ToLowerInvariant()}||{ResolveCacheKey(titleId, title).ToLowerInvariant()}";

    private static Achievement CloneAchievement(Achievement achievement) => new()
    {
        Platform = achievement.Platform,
        GameTitle = achievement.GameTitle,
        AchievementId = achievement.AchievementId,
        Name = achievement.Name,
        Description = achievement.Description,
        UnlockedAt = achievement.UnlockedAt,
        IconUrl = achievement.IconUrl,
    };

    private static void MergeAchievementsIntoLibrary(
        List<Game> library,
        IReadOnlyList<Achievement> achievements)
    {
        if (library.Count == 0 || achievements.Count == 0) return;

        var byGame = achievements
            .Where(a => !string.IsNullOrEmpty(a.UnlockedAt))
            .GroupBy(a => $"{a.Platform.ToLowerInvariant()}||{a.GameTitle.ToLowerInvariant()}")
            .ToDictionary(g => g.Key, g => g.ToList(), StringComparer.OrdinalIgnoreCase);

        foreach (var game in library)
        {
            string gameKey = $"{game.Platform.ToLowerInvariant()}||{game.Title.ToLowerInvariant()}";
            if (!byGame.TryGetValue(gameKey, out var unlockedForGame) || unlockedForGame.Count == 0)
                continue;

            if (game.GameAchievements == null || game.GameAchievements.Count == 0)
            {
                game.GameAchievements = unlockedForGame.Select(CloneAchievement).ToList();
                if (game.GameAchievements.Count > game.TotalAchievements)
                    game.TotalAchievements = game.GameAchievements.Count;
                continue;
            }

            foreach (var unlocked in unlockedForGame)
            {
                var existing = game.GameAchievements.FirstOrDefault(a =>
                    (!string.IsNullOrEmpty(a.AchievementId) &&
                     !string.IsNullOrEmpty(unlocked.AchievementId) &&
                     string.Equals(a.AchievementId, unlocked.AchievementId, StringComparison.OrdinalIgnoreCase)) ||
                    string.Equals(a.Name, unlocked.Name, StringComparison.OrdinalIgnoreCase));

                if (existing != null)
                {
                    if (string.IsNullOrEmpty(existing.UnlockedAt))
                        existing.UnlockedAt = unlocked.UnlockedAt;
                    if (string.IsNullOrEmpty(existing.AchievementId))
                        existing.AchievementId = unlocked.AchievementId;
                    if (string.IsNullOrEmpty(existing.Name))
                        existing.Name = unlocked.Name;
                    if (string.IsNullOrEmpty(existing.Description))
                        existing.Description = unlocked.Description;
                    if (string.IsNullOrEmpty(existing.IconUrl))
                        existing.IconUrl = unlocked.IconUrl;
                }
                else
                {
                    game.GameAchievements.Add(CloneAchievement(unlocked));
                }
            }

            if (game.GameAchievements.Count > game.TotalAchievements)
                game.TotalAchievements = game.GameAchievements.Count;
        }
    }

    /// "My Games" list from the Games.Database.  Groups cards by platform to
    /// minimise API calls; results are cached on disk (24 h TTL) so subsequent
    /// launches are instant.  Updates each <see cref="LocalGameCardVm.CoverUrl"/>
    /// on the UI thread so card images appear progressively as data loads.
    /// Works for both real scan mode and demo mode.
    /// </summary>
    private async Task EnrichMyGamesListAsync()
    {
        try
        {
            // Called on the UI thread; snapshot the cards here, then do all matching and I/O off it so a big library never stalls the UI.
            var sources = LibraryVm.GetMyGameSources();
            if (sources.Count == 0) return;
            var cards = LibraryVm.GetMyGameCardsDictionary();
            await Task.Run(() => EnrichMyGamesCoreAsync(sources, cards)).ConfigureAwait(false);
        }
        catch { /* best-effort — cards already show gradient placeholder */ }
    }

    private async Task EnrichMyGamesCoreAsync(IReadOnlyList<(string Title, string Platform, string? TitleId)> sources,
                                              Dictionary<string, LocalGameCardVm> cards)
    {
        static string CardKey(string platform, string title) => $"{platform.ToLowerInvariant()}||{title.ToLowerInvariant()}";
        var byPlatform = sources
            .GroupBy(s => s.Platform, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.Select(s => (s.Title, s.TitleId)).ToList(), StringComparer.OrdinalIgnoreCase);

        foreach (var (platform, entries) in byPlatform)
        {
            try
            {
                var dbGames = await GameOsClient.FetchGamesDatabaseAsync(platform).ConfigureAwait(false);
                if (dbGames.Count == 0) continue;

                var updates = new List<(LocalGameCardVm Card, string? Cover, string? Title)>();
                foreach (var (title, titleId) in entries)
                {
                    var db = FindDatabaseGame(dbGames, title, titleId);
                    if (db == null || !cards.TryGetValue(CardKey(platform, title), out var card)) continue;

                    // Resolve the real game title for TitleID-based ROM cards (e.g. "CUSA00572" → "God of War Ragnarök").
                    string? realTitle = (!string.IsNullOrEmpty(titleId) && db.Title != null &&
                                         !string.Equals(card.Title, db.Title, StringComparison.OrdinalIgnoreCase)) ? db.Title : null;
                    string? coverUrl = string.IsNullOrEmpty(card.CoverUrl) ? db.CoverUrl : null;
                    if (coverUrl != null || realTitle != null) updates.Add((card, coverUrl, realTitle));
                }
                if (updates.Count == 0) continue;

                // One small batch at a time keeps the UI responsive while covers appear progressively.
                const int batch = 25;
                for (int i = 0; i < updates.Count; i += batch)
                {
                    var chunk = updates.GetRange(i, Math.Min(batch, updates.Count - i));
                    Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                    {
                        foreach (var (card, cover, real) in chunk)
                        {
                            if (!string.IsNullOrEmpty(cover) && string.IsNullOrEmpty(card.CoverUrl)) card.CoverUrl = cover;
                            if (!string.IsNullOrEmpty(real)) card.DisplayTitle = real;
                        }
                    }, Avalonia.Threading.DispatcherPriority.Background);
                    await Task.Delay(30).ConfigureAwait(false);
                }
            }
            catch { /* best-effort per platform */ }
        }

        await EnrichFromMetadataProvidersAsync(sources, cards).ConfigureAwait(false);
    }

    /// <summary>
    /// Scanned games, repacks and ROMs that the Game OS database could not cover get free metadata: Steam's store for
    /// PC (title or steam_appid.txt, so cracked copies work), plus SteamGridDB / TheGamesDB / IGDB when keys are set.
    /// Results are cached locally and queued for the Game OS games database.
    /// </summary>
    private async Task EnrichFromMetadataProvidersAsync(IEnumerable<(string Title, string Platform, string? TitleId)> sources,
                                                        Dictionary<string, LocalGameCardVm> cards)
    {
        var cfg = AppSettingsService.Load();
        bool keyed = !string.IsNullOrWhiteSpace(cfg.SteamGridDbApiKey) || !string.IsNullOrWhiteSpace(cfg.TheGamesDbApiKey)
                     || (!string.IsNullOrWhiteSpace(cfg.IgdbClientId) && !string.IsNullOrWhiteSpace(cfg.IgdbClientSecret));
        int budget = 40; // network lookups per pass; cached results are free
        foreach (var (title, platform, titleId) in sources.Distinct())
        {
            bool pc = string.Equals(platform, "PC", StringComparison.OrdinalIgnoreCase);
            if (!pc && !keyed) continue;
            if (!cards.TryGetValue($"{platform.ToLowerInvariant()}||{title.ToLowerInvariant()}", out var card) || !string.IsNullOrEmpty(card.CoverUrl)) continue;
            // A raw title id (e.g. CUSA00572) is not searchable; use the resolved name or skip.
            string search = card.DisplayTitle ?? (string.IsNullOrEmpty(titleId) ? title : "");
            if (search == "") continue;
            try
            {
                bool cached = GameMetadataResolver.LoadCached(GameMetadataResolver.CleanTitle(search), platform) is { IsEmpty: false };
                if (!cached && budget-- <= 0) break;
                string? dir = card.SourceGame?.FolderPath;
                var meta = await GameMetadataResolver.ResolveAsync(search, dir, platform,
                    cfg.SteamGridDbApiKey, cfg.TheGamesDbApiKey, cfg.IgdbClientId, cfg.IgdbClientSecret).ConfigureAwait(false);
                if (meta.IsEmpty) continue;
                Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                {
                    if (string.IsNullOrEmpty(card.CoverUrl) && meta.CoverUrl != "") card.CoverUrl = meta.CoverUrl;
                },
                Avalonia.Threading.DispatcherPriority.Background);
            }
            catch (Exception ex) { DevLogService.Log($"[Metadata] '{title}' ({platform}): {ex.Message}"); }
        }
        RefreshDashboardLocalGames();
    }

    /// <summary>
    /// Enriches "Continue Playing" dashboard cards that are missing cover art.
    /// Handles activity-only and cloud-library cards whose CoverUrl was not set
    /// when the dashboard was first built (e.g. before EnrichLibraryFromDatabaseAsync
    /// completed).  Fetches the platform's Games.Database and updates the card's
    /// CoverUrl on the UI thread so images appear progressively.
    /// </summary>
    private async Task EnrichDashboardCoversAsync()
    {
        try
        {
            // Snapshot of cards still missing covers (read on caller's thread)
            var toEnrich = DashboardVm.RecentLocalGames
                .Where(c => string.IsNullOrEmpty(c.CoverUrl))
                .Select(c => (c.EffectiveTitle, c.Platform,
                              TitleId: c.SourceRom?.TitleId ?? c.SourceCloudGame?.TitleId))
                .Where(t => !string.IsNullOrEmpty(t.Platform))
                .Distinct()
                .ToList();

            if (toEnrich.Count == 0) return;

            var byPlatform = toEnrich
                .GroupBy(t => t.Platform, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(g => g.Key, g => g.ToList(), StringComparer.OrdinalIgnoreCase);

            foreach (var (platform, entries) in byPlatform)
            {
                try
                {
                    var dbGames = await GameOsClient.FetchGamesDatabaseAsync(platform);
                    if (dbGames.Count == 0) continue;

                    foreach (var (title, _, titleId) in entries)
                    {
                        var db = FindDatabaseGame(dbGames, title, titleId);
                        if (string.IsNullOrEmpty(db?.CoverUrl)) continue;

                        string cover = db.CoverUrl!;
                        Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                        {
                            foreach (var card in DashboardVm.RecentLocalGames
                                .Where(c => string.IsNullOrEmpty(c.CoverUrl) &&
                                            string.Equals(c.EffectiveTitle, title,
                                                StringComparison.OrdinalIgnoreCase) &&
                                            string.Equals(c.Platform, platform,
                                                StringComparison.OrdinalIgnoreCase)))
                            {
                                card.CoverUrl = cover;
                            }
                        },
                Avalonia.Threading.DispatcherPriority.Background);
                    }
                }
                catch { /* best-effort per platform */ }
            }
        }
        catch { /* best-effort */ }
    }

    /// <summary>
    /// if found, enriches the currently-open detail panel with cover, description, trailer,
    /// screenshots and achievements — the same data shown on the website.
    /// Title matching handles Windows-safe folder names such as
    /// "Call of Duty - Black Ops II" → "Call of Duty: Black Ops II".
    /// When <paramref name="steamAppId"/> is provided and the game has no achievements in the
    /// database, the Steam API is queried to fetch and upload a fresh achievement schema.
    /// </summary>
    /// <summary>Game Info falls back to the cover the library card already shows (metadata providers / cache).</summary>
    private void ApplyLibraryCoverToDetail(string title, string platform)
    {
        void Apply()
        {
            if (!string.IsNullOrEmpty(DetailVm.CoverUrl)) return;
            string? cover = LibraryVm.FindMyGameCard(title, platform)?.CoverUrl;
            if (string.IsNullOrEmpty(cover))
            {
                var meta = GameMetadataResolver.LoadCached(GameMetadataResolver.CleanTitle(title), platform);
                if (meta is { CoverUrl: not "" }) cover = meta.CoverUrl;
            }
            if (!string.IsNullOrEmpty(cover)) DetailVm.CoverUrl = cover;
        }
        if (Avalonia.Threading.Dispatcher.UIThread.CheckAccess()) Apply();
        else Avalonia.Threading.Dispatcher.UIThread.Post(Apply,
                Avalonia.Threading.DispatcherPriority.Background);
    }

    private async Task EnrichLocalGameDetailAsync(string localTitle, string platform,
                                                   string? titleId = null, int steamAppId = 0)
    {
        ApplyLibraryCoverToDetail(localTitle, platform);
        // Load cached metadata on a background thread to avoid blocking the UI with file I/O.
        DatabaseGame? dbGame = null;
        var cached = await System.Threading.Tasks.Task.Run(
            () => _metadataCache.LoadCachedGameInfo(platform, titleId, localTitle))
            .ConfigureAwait(true);   // resume on UI thread so Dispatcher.Post is safe
        if (cached != null)
        {
            Avalonia.Threading.Dispatcher.UIThread.Post(() => DetailVm.EnrichFromDatabaseGame(cached),
                Avalonia.Threading.DispatcherPriority.Background);
            if (steamAppId <= 0 && cached.AppId.HasValue)
                steamAppId = (int)cached.AppId.Value;
        }

        try
        {
            var dbGames = await GameOsClient.FetchGamesDatabaseAsync(platform);
            dbGame = FindDatabaseGame(dbGames, localTitle, titleId);

            // Resolve effective Steam AppId: prefer the caller's value, fall back to DB entry
            if (steamAppId <= 0 && dbGame?.AppId.HasValue == true)
                steamAppId = (int)dbGame.AppId!.Value;

            if (dbGame != null)
            {
                Avalonia.Threading.Dispatcher.UIThread.Post(
                    () => DetailVm.EnrichFromDatabaseGame(dbGame),
                Avalonia.Threading.DispatcherPriority.Background);
            }
        }
        catch
        {
            if (cached != null)
            {
                DevLogService.Log($"[Detail] Using cached game.json for '{localTitle}' ({platform}) — network unavailable.");
            }
        }

        // Metadata-provider covers (Steam/SGDB/IGDB…) may have arrived while the DB lookup ran.
        ApplyLibraryCoverToDetail(localTitle, platform);

        // Game OS database data wins; Steam only fills what it left empty.
        if (steamAppId > 0)
            Avalonia.Threading.Dispatcher.UIThread.Post(() => _ = DetailVm.FillMissingFromSteamAsync(steamAppId),
                Avalonia.Threading.DispatcherPriority.Background);

        // For PC Steam games whose achievements are missing from the database, automatically
        // fetch the schema from Steam, upload it to the Games.Database, and sync the
        // player's unlocked achievements so the detail view shows them immediately.
        bool noDbAchievements = string.IsNullOrEmpty(dbGame?.AchievementsUrl);
        if (noDbAchievements && steamAppId > 0 &&
            string.Equals(platform, "PC", StringComparison.OrdinalIgnoreCase))
        {
            _ = TryContributeSteamGameAchievementsAsync(steamAppId, localTitle);
        }
    }

    /// <summary>
    /// After login, enriches library games that are missing cover art / description /
    /// trailer with data from the public Games.Database — mirrors the web app's
    /// <c>openGameModalFromLibrary → fetchGamesDbPlatform(platform)</c> flow.
    /// Groups games by platform to minimise API calls; results are cached on disk
    /// so subsequent launches are instant.
    /// </summary>
    private async Task EnrichLibraryFromDatabaseAsync(List<Game> library)
    {
        // Enrich games that are missing any visual metadata or the achievements URL
        var toEnrich = library
            .Where(g => string.IsNullOrEmpty(g.CoverUrl)
                     || string.IsNullOrEmpty(g.Description)
                     || string.IsNullOrEmpty(g.AchievementsUrl))
            .ToList();

        if (toEnrich.Count == 0) return;

        // Group by platform so we fetch each platform database at most once
        var platforms = toEnrich
            .Select(g => g.Platform)
            .Where(p => !string.IsNullOrEmpty(p))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        foreach (var platform in platforms)
        {
            try
            {
                var dbGames = await GameOsClient.FetchGamesDatabaseAsync(platform);
                if (dbGames.Count == 0) continue;

                var platformGames = toEnrich
                    .Where(g => string.Equals(g.Platform, platform, StringComparison.OrdinalIgnoreCase))
                    .ToList();

                bool anyUpdated = false;
                foreach (var game in platformGames)
                {
                    var dbGame = FindDatabaseGame(dbGames, game.Title, game.TitleId);
                    if (dbGame == null) continue;

                    // Only fill in fields that are still empty
                    if (string.IsNullOrEmpty(game.CoverUrl) && !string.IsNullOrEmpty(dbGame.CoverUrl))
                    { game.CoverUrl = dbGame.CoverUrl; anyUpdated = true; }
                    if (string.IsNullOrEmpty(game.Description) && !string.IsNullOrEmpty(dbGame.Description))
                    { game.Description = dbGame.Description; anyUpdated = true; }
                    if (string.IsNullOrEmpty(game.TrailerUrl) && !string.IsNullOrEmpty(dbGame.TrailerUrl))
                    { game.TrailerUrl = dbGame.TrailerUrl; anyUpdated = true; }
                    if ((game.Screenshots == null || game.Screenshots.Count == 0)
                        && dbGame.Screenshots != null && dbGame.Screenshots.Count > 0)
                    { game.Screenshots = dbGame.Screenshots; anyUpdated = true; }
                    if (!string.IsNullOrEmpty(dbGame.TitleId) && string.IsNullOrEmpty(game.TitleId))
                    { game.TitleId = dbGame.TitleId; anyUpdated = true; }
                    if (string.IsNullOrEmpty(game.Genre) && !string.IsNullOrEmpty(dbGame.Genre))
                    { game.Genre = dbGame.Genre; anyUpdated = true; }
                    // Enrich achievements URL so non-PC games show achievements when opened
                    if (string.IsNullOrEmpty(game.AchievementsUrl) && !string.IsNullOrEmpty(dbGame.AchievementsUrl))
                    { game.AchievementsUrl = dbGame.AchievementsUrl; anyUpdated = true; }
                    if (string.IsNullOrEmpty(game.ExophaseUrl) && !string.IsNullOrEmpty(dbGame.ExophaseUrl))
                    { game.ExophaseUrl = dbGame.ExophaseUrl; anyUpdated = true; }
                }

                // Refresh the library UI once per platform batch if anything changed
                if (anyUpdated)
                {
                    Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                    {
                        LibraryVm.Load(_library);
                        // Pass localCards so the "Continue Playing" section rebuilds with
                        // newly-enriched cover URLs on cloud game cards.
                    },
                Avalonia.Threading.DispatcherPriority.Background);
                    ScheduleDashboardReload();
                    // Also re-run cover enrichment for any dashboard cards still missing covers
                    _ = EnrichDashboardCoversAsync();

                    // Cache achievements.json for any games that just had their AchievementsUrl
                    // set (they may have been skipped by BackgroundCacheLibraryAsync which ran
                    // concurrently before the URL was known).
                    var toCache = platformGames
                        .Where(g => !string.IsNullOrEmpty(g.AchievementsUrl) &&
                                    _metadataCache.GetCachedAchievementsPath(g.Platform, g.TitleId, g.Title) == null)
                        .Select(g => (g.Platform, g.TitleId, g.Title, g.AchievementsUrl!))
                        .ToList();
                    if (toCache.Count > 0)
                        _ = Task.Run(async () =>
                        {
                            foreach (var (p, tid, t, aUrl) in toCache)
                            {
                                try { await _metadataCache.CacheLocalGameAsync(p, tid, t, null, aUrl).ConfigureAwait(false); }
                                catch { /* best-effort */ }
                            }
                        });
                }
            }
            catch { /* best-effort — library is still usable without enrichment */ }
        }
    }

    /// <summary>
    /// Tries to match a local game folder title against the Games.Database.
    /// Attempts (in order):
    ///   1. TitleID lookup (most precise).
    ///   2. Exact case-insensitive match.
    ///   3. After removing trademark/copyright symbols (™, ®, ©).
    ///   4. After removing [Repack] / [repack] style markers.
    ///   5. After applying NormalizeGameTitle (Windows " - " → ": " and HTML entities).
    ///   6. After applying both stripping and normalisation.
    ///   7. Against each game's AlternateNames list.
    /// </summary>
    private static DatabaseGame? FindDatabaseGame(List<DatabaseGame> dbGames, string localTitle)
        => FindDatabaseGame(dbGames, localTitle, null);

    private static DatabaseGame? FindDatabaseGame(List<DatabaseGame> dbGames, string localTitle, string? titleId)
    {
        // 0. TitleID lookup (most precise — works for PS3/PS4/Switch folder-named games)
        if (!string.IsNullOrEmpty(titleId))
        {
            var byTitleId = dbGames.FirstOrDefault(g =>
                string.Equals(g.TitleId, titleId, StringComparison.OrdinalIgnoreCase));
            if (byTitleId != null) return byTitleId;
        }

        // 1. Exact case-insensitive match
        var exact = dbGames.FirstOrDefault(g =>
            string.Equals(g.Title, localTitle, StringComparison.OrdinalIgnoreCase));
        if (exact != null) return exact;

        // 2. Strip trademark/copyright/registered symbols (e.g. "Mario Kart™ 8 Deluxe" → "Mario Kart 8 Deluxe")
        string noSymbols = PlatformHelper.StripSpecialSymbols(localTitle);
        if (!string.Equals(noSymbols, localTitle, StringComparison.Ordinal))
        {
            var byNoSymbols = dbGames.FirstOrDefault(g =>
                string.Equals(PlatformHelper.StripSpecialSymbols(g.Title ?? ""), noSymbols, StringComparison.OrdinalIgnoreCase));
            if (byNoSymbols != null) return byNoSymbols;
        }

        // 3. Strip [Repack] / [repack] / "[FitGirl Repack]" style suffixes
        string stripped = StripRepackMarkers(localTitle);
        if (!string.Equals(stripped, localTitle, StringComparison.Ordinal))
        {
            var byStripped = dbGames.FirstOrDefault(g =>
                string.Equals(g.Title, stripped, StringComparison.OrdinalIgnoreCase));
            if (byStripped != null) return byStripped;
        }

        // 4. Normalise Windows-safe title separators and HTML entities
        string normalized = NormalizeGameTitle(localTitle);
        if (!string.Equals(normalized, localTitle, StringComparison.Ordinal))
        {
            var byNorm = dbGames.FirstOrDefault(g =>
                string.Equals(g.Title, normalized, StringComparison.OrdinalIgnoreCase));
            if (byNorm != null) return byNorm;
        }

        // 5. Try stripping + normalising together
        string strippedNorm = NormalizeGameTitle(stripped);
        if (!string.Equals(strippedNorm, localTitle, StringComparison.Ordinal))
        {
            var byStrippedNorm = dbGames.FirstOrDefault(g =>
                string.Equals(g.Title, strippedNorm, StringComparison.OrdinalIgnoreCase));
            if (byStrippedNorm != null) return byStrippedNorm;
        }

        // 6. Match against AlternateNames (e.g. "GoW" → "God of War", "TLOU2" → "The Last of Us Part II")
        var byAltName = dbGames.FirstOrDefault(g =>
            g.AlternateNames != null &&
            g.AlternateNames.Any(alt =>
                string.Equals(alt, localTitle,  StringComparison.OrdinalIgnoreCase) ||
                string.Equals(alt, noSymbols,   StringComparison.OrdinalIgnoreCase) ||
                string.Equals(alt, stripped,    StringComparison.OrdinalIgnoreCase) ||
                string.Equals(alt, normalized,  StringComparison.OrdinalIgnoreCase) ||
                string.Equals(
                    PlatformHelper.NormalizeTitleForComparison(alt),
                    PlatformHelper.NormalizeTitleForComparison(localTitle),
                    StringComparison.Ordinal)));
        if (byAltName != null) return byAltName;

        // 7. Canonical fuzzy-key title match (punctuation/metadata-insensitive)
        string localCanonical = PlatformHelper.NormalizeTitleForComparison(localTitle);
        if (!string.IsNullOrEmpty(localCanonical))
        {
            var byCanonical = dbGames.FirstOrDefault(g =>
                string.Equals(
                    PlatformHelper.NormalizeTitleForComparison(g.Title ?? ""),
                    localCanonical,
                    StringComparison.Ordinal));
            if (byCanonical != null) return byCanonical;
        }

        return null;
    }

    /// <summary>
    /// Removes duplicate library entries that share the same platform + title.
    /// This can happen when a game was added manually and then again via Steam import,
    /// or when the Games.Database contains multiple entries for the same title with
    /// different AppIds.  The entry that carries a SteamAppId (or the most complete
    /// data) is kept; the others are discarded.
    /// </summary>
    private static List<Game> DeduplicateLibrary(List<Game> library)
    {
        var seen      = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        // Track seen SteamAppIds (PC only) so same-game entries with different title
        // variants (e.g. "Call of Duty®: Black Ops III" vs "Call of Duty: Black Ops III")
        // are combined into one — the same treatment Xbox 360 games get via title-based dedup.
        var seenSteamAppIds = new HashSet<long>();
        var result    = new List<Game>(library.Count);

        // Process games with a SteamAppId first so they are preferred over stub entries.
        // Within same-AppId ties, prefer entries that have richer metadata (cover URL).
        var ordered = library
            .OrderByDescending(g => g.SteamAppId.HasValue && g.SteamAppId.Value > 0 ? 1 : 0)
            .ThenByDescending(g => string.IsNullOrEmpty(g.CoverUrl) ? 0 : 1);

        foreach (var game in ordered)
        {
            // Primary dedup key: platform + exact title
            string titleLower    = game.Title?.ToLowerInvariant() ?? "";
            string platformLower = game.Platform?.ToLowerInvariant() ?? "";
            string key           = $"{platformLower}||{titleLower}";

            // Secondary key: platform + canonical fuzzy title (handles punctuation,
            // symbol, and metadata suffix variants).
            string canonicalTitle = Models.PlatformHelper.NormalizeTitleForComparison(game.Title ?? "");
            string canonicalKey   = $"{platformLower}||{canonicalTitle}";

            // Check by exact key first; fall through to normalised key so that the
            // same game showing up under marginally different title strings is caught.
            bool isDuplicate = !seen.Add(key);
            if (!isDuplicate && canonicalKey != key)
                isDuplicate = seen.Contains(canonicalKey);

            // Tertiary check: deduplicate by SteamAppId for PC games.
            // A non-zero AppId is the authoritative identifier for a Steam game, so two
            // entries that share one (but may differ in title encoding, e.g. ® vs nothing)
            // are always the same game and must be merged.
            if (!isDuplicate &&
                game.SteamAppId.HasValue && game.SteamAppId.Value > 0 &&
                string.Equals(game.Platform, "PC", StringComparison.OrdinalIgnoreCase))
            {
                isDuplicate = !seenSteamAppIds.Add(game.SteamAppId.Value);
            }

            if (!isDuplicate)
            {
                // Register both keys so future duplicates are caught either way
                seen.Add(canonicalKey);
                if (game.SteamAppId.HasValue && game.SteamAppId.Value > 0)
                    seenSteamAppIds.Add(game.SteamAppId.Value); // idempotent if already added above
                result.Add(game);
            }
            else
            {
                // Merge useful fields from the duplicate into the already-kept entry.
                // Match by AppId first (most reliable), then fall back to title.
                var kept = (game.SteamAppId.HasValue && game.SteamAppId.Value > 0
                    ? result.FirstOrDefault(g =>
                          g.SteamAppId.HasValue && g.SteamAppId.Value == game.SteamAppId.Value)
                    : null)
                    ?? result.FirstOrDefault(g =>
                        string.Equals(g.Platform, game.Platform, StringComparison.OrdinalIgnoreCase) &&
                        (string.Equals(g.Title, game.Title, StringComparison.OrdinalIgnoreCase) ||
                         string.Equals(
                             Models.PlatformHelper.NormalizeTitleForComparison(g.Title ?? ""),
                             Models.PlatformHelper.NormalizeTitleForComparison(game.Title ?? ""),
                             StringComparison.Ordinal)));
                if (kept != null)
                {
                    if (!kept.SteamAppId.HasValue && game.SteamAppId.HasValue)
                        kept.SteamAppId = game.SteamAppId;
                    if (string.IsNullOrEmpty(kept.CoverUrl) && !string.IsNullOrEmpty(game.CoverUrl))
                        kept.CoverUrl = game.CoverUrl;
                    if (string.IsNullOrEmpty(kept.AchievementsUrl) && !string.IsNullOrEmpty(game.AchievementsUrl))
                        kept.AchievementsUrl = game.AchievementsUrl;
                    // Carry forward the highest playtime so it isn't lost when a duplicate
                    // entry (e.g. same game under a different AppID) has more play data.
                    if (game.PlaytimeMinutes > kept.PlaytimeMinutes)
                        kept.PlaytimeMinutes = game.PlaytimeMinutes;
                }
            }
        }

        return result;
    }

    /// <summary>
    /// Removes common repack annotation patterns from a folder/file name so
    /// the clean game title can be matched against the Games.Database.
    /// Examples:
    ///   "Call of Duty [Repack]"         → "Call of Duty"
    ///   "The Witcher 3 [FitGirl Repack]"→ "The Witcher 3"
    ///   "[Repack] Cyberpunk 2077"        → "Cyberpunk 2077"
    /// </summary>
    internal static string StripRepackMarkers(string title)
    {
        if (string.IsNullOrEmpty(title)) return title;
        return _repackMarkerRegex.Replace(title, "").Trim();
    }

    // Matches "[Repack]", "[FitGirl Repack]", "[DODI Repack]", etc. (case-insensitive)
    private static readonly Regex _repackMarkerRegex =
        new(@"\[[\w\s]*[Rr]epack[\w\s]*\]", RegexOptions.Compiled | RegexOptions.IgnoreCase);

    /// <summary>
    /// Converts a Windows folder-safe game name to its canonical form.
    /// Windows folder names cannot contain ":" so installers often replace
    /// "Franchise: Subtitle" with "Franchise - Subtitle".
    /// This method reverses that substitution so the database lookup succeeds
    /// and the correct title is displayed in the UI.
    /// Only the first " - " separator is replaced (non-greedy) to preserve any
    /// additional dashes in the subtitle (e.g. "Game - Part 1 - Episode 2"
    /// becomes "Game: Part 1 - Episode 2").
    /// Also decodes HTML entities such as &amp;#39; → ' and &amp;amp; → &amp;
    /// </summary>
    internal static string NormalizeGameTitle(string title)
    {
        if (string.IsNullOrEmpty(title)) return title;
        // Replace only the first " - " with ": " to reconstruct subtitle separators
        string result = _titleNormalizeRegex.Replace(title, "$1: $2");
        // Decode HTML entities that sometimes appear in database titles
        result = WebUtility.HtmlDecode(result);
        return result;
    }

    // Compiled once for the process lifetime (called on every local game detail open)
    private static readonly Regex _titleNormalizeRegex =
        new(@"^(.+?) - (.+)$", RegexOptions.Compiled);

    [RelayCommand]
    private void SignOut()
    {
        _lfg?.StopHosting();
        // Stop all background timers before clearing credentials
        _messagePoller?.Dispose();
        _messagePoller = null;
        _lastKnownMessageAt.Clear();

        _presenceTimer?.Dispose();
        _presenceTimer = null;

        StopLauncherUpdateTimer();
        StopFriendPresencePoller();
        StopOfflineReconnectTimer();
        StopSyncCheckTimer();
        StopHeartbeatPoller();

        // Unsubscribe from session-saved cloud sync and clear the per-user path
        PlaytimeService.SessionSaved -= OnSessionSaved;
        _playtimeSvc.ConfigureWatchdog(null, null);
        PlaytimeService.ClearCurrentUser();
        MediaVm.EndAllSessions();
        MediaStatsService.SetCurrentUser(null);
        Services.StoreAccountsService.SetCurrentUser(null);
        SettingsVm.LoadStoreAccounts();

        // Clear the saved token so the next launch shows the login form
        // (equivalent to the web calling localStorage.removeItem('gameOSUser'))
        if (_client.LoggedInUser != null)
            _sessionCache.ClearToken(_client.LoggedInUser);

        _client.Logout();
        _library      = new();
        _achievements = new();
        _profile      = new();

        // Refresh login screen with up-to-date saved accounts and offline profiles
        LoginVm.RefreshForAccountSwitch();

        LoginVm.Username = "";
        LoginVm.Password = "";
        LoginVm.ErrorMessage = "";
        LoginVm.ShowRegister = false;

        ShowMain  = false;
        ShowDetail = false;
        ShowLogin = true;
        IsOfflineMode = false;
    }

    /// <summary>
    /// Returns to the accounts / login section without clearing offline caches so
    /// that all previously-logged-in profiles remain available for offline selection.
    /// Unlike <see cref="SignOut"/>, this does not clear the saved token — the current
    /// session can be silently restored if the user selects the same account again.
    /// </summary>
    [RelayCommand]
    private void SwitchAccount()
    {
        _lfg?.StopHosting();
        // Stop all background timers
        _messagePoller?.Dispose();
        _messagePoller = null;
        _lastKnownMessageAt.Clear();

        _presenceTimer?.Dispose();
        _presenceTimer = null;

        StopLauncherUpdateTimer();
        StopFriendPresencePoller();
        StopOfflineReconnectTimer();
        StopSyncCheckTimer();
        StopHeartbeatPoller();

        // Unsubscribe from session-saved cloud sync and clear the per-user path
        PlaytimeService.SessionSaved -= OnSessionSaved;
        PlaytimeService.ClearCurrentUser();

        // Keep the session token so the account can be silently restored; only clear
        // in-memory state so the launcher returns to the account selection screen.
        _client.Logout();
        _library      = new();
        _achievements = new();
        _profile      = new();

        // Refresh login screen showing all available accounts (session + offline profiles)
        LoginVm.RefreshForAccountSwitch();

        LoginVm.Username = "";
        LoginVm.Password = "";
        LoginVm.ErrorMessage = "";
        LoginVm.ShowRegister = false;

        ShowMain  = false;
        ShowDetail = false;
        ShowLogin = true;
        IsOfflineMode = false;
    }

    /// <summary>
    /// Shuts down the application immediately.  Equivalent to the Power → Exit in
    /// Windows — stops all background services and exits the process.
    /// </summary>
    [RelayCommand]
    private void ExitApp()
    {
        Dispose();
        // Use the Avalonia lifetime for a clean shutdown
        if (Avalonia.Application.Current?.ApplicationLifetime is
            Avalonia.Controls.ApplicationLifetimes.IClassicDesktopStyleApplicationLifetime desktop)
        {
            desktop.Shutdown();
        }
        else
        {
            Environment.Exit(0);
        }
    }

    public void Dispose()
    {
        _manualSyncCts?.Cancel();
        _manualSyncCts?.Dispose();
        _manualSyncCts = null;
        foreach (var kvp in _exophasePollers.ToArray())
        {
            if (_exophasePollers.TryRemove(kvp.Key, out var cts))
            {
                cts.Cancel();
                cts.Dispose();
            }
        }
        _messagePoller?.Dispose();
        _messagePoller = null;
        _presenceTimer?.Dispose();
        _presenceTimer = null;
        StopLauncherUpdateTimer();
        StopFriendPresencePoller();
        StopOfflineReconnectTimer();
        StopSyncCheckTimer();
        StopHeartbeatPoller();
        _scanner.Dispose();
        (_client as IDisposable)?.Dispose();
        StoreVm.Dispose();
        _playtimeSvc.Dispose();
    }

    // ── Presence heartbeat ─────────────────────────────────────────────────────

    /// <summary>
    /// Starts a background timer that refreshes the logged-in user's presence
    /// timestamp every 2 minutes, mirroring the web app's heartbeat:
    /// <code>setInterval(() =&gt; updatePresence(username), 2 * 60 * 1000)</code>
    /// A friend is considered Online when their lastSeen is less than 5 minutes old.
    /// The timer fires for the first time after 2 minutes (the initial call happens
    /// immediately in <see cref="OnLoginSuccess"/> before this method is invoked).
    /// </summary>
    private void StartPresenceHeartbeat()
    {
        _ = _lfg?.JoinSwarmAsync();
        _presenceTimer?.Dispose();
        _presenceTimer = new Timer(_ =>
        {
            // Include the currently running game so friends always see an accurate status.
            // DetailVm.IsGameRunning ? DetailVm.RunningTitle : null means "In Game" or "Dashboard".
            string? currentGame = DetailVm.IsGameRunning ? DetailVm.RunningTitle : null;
            Task.Run(async () =>
            {
                try   { await _client.UpdatePresenceAsync(currentGame).ConfigureAwait(false); }
                catch { /* presence update failure is non-fatal */ }
                if (_lfg != null) await _lfg.JoinSwarmAsync().ConfigureAwait(false);
            });
        }, null, TimeSpan.FromMinutes(2), TimeSpan.FromMinutes(2));
    }

    // ── Friend presence polling ────────────────────────────────────────────────

    /// <summary>
    /// Starts a background timer that fires every 2 minutes to check whether any
    /// friends have come online or started playing a game.  When enabled settings are
    /// detected the appropriate toast notifications are fired.
    /// The first tick is intentionally delayed by 2 minutes so that the initial
    /// "all friends come online" burst at login does not fire a flood of toasts.
    /// </summary>
    private void StartFriendPresencePolling()
    {
        _friendPresencePoller?.Dispose();
        _friendPresenceInitialized = false;
        _lastKnownFriendPresence.Clear();

        _friendPresencePoller = new Timer(_ =>
        {
            Task.Run(async () =>
            {
                try   { await PollFriendPresenceAsync().ConfigureAwait(false); }
                catch { /* non-fatal */ }
            });
        }, null, TimeSpan.FromMinutes(2), TimeSpan.FromMinutes(2));
    }

    private void StopFriendPresencePoller()
    {
        _friendPresencePoller?.Dispose();
        _friendPresencePoller = null;
        _friendPresenceInitialized = false;
        _lastKnownFriendPresence.Clear();
    }

    /// <summary>
    /// Fetches presence data for all friends and fires notifications when a status
    /// change is detected (online/offline transition or new game started).
    /// </summary>
    private async Task PollFriendPresenceAsync()
    {
        var settings = AppSettingsService.Load();
        bool notifyOnline    = settings.NotifyFriendOnline;
        bool notifyGameStart = settings.NotifyFriendGameStart;
        if (!notifyOnline && !notifyGameStart) return;

        List<string> friends;
        try   { friends = await _client.GetFriendsAsync().ConfigureAwait(false); }
        catch { return; }

        if (friends.Count == 0) return;

        foreach (var friend in friends)
        {
            try
            {
                var presence = await _client.GetFriendPresenceAsync(friend).ConfigureAwait(false);
                if (presence == null) continue;

                // Determine online status: lastSeen within 5 minutes
                bool isOnline = false;
                if (!string.IsNullOrEmpty(presence.LastSeen) &&
                    DateTime.TryParse(presence.LastSeen,
                        System.Globalization.CultureInfo.InvariantCulture,
                        System.Globalization.DateTimeStyles.RoundtripKind, out var lastSeen))
                {
                    isOnline = (DateTime.UtcNow - lastSeen).TotalMinutes < 5;
                }

                string? currentGame = presence.CurrentGame;

                bool wasKnown = _lastKnownFriendPresence.TryGetValue(friend, out var prev);

                if (_friendPresenceInitialized && wasKnown)
                {
                    // Friend came online
                    if (notifyOnline && isOnline && !prev.IsOnline)
                        NotificationService.ShowFriendOnlineNotification(friend);
                    else if (notifyOnline && !isOnline && prev.IsOnline)
                        NotificationService.ShowFriendOfflineNotification(friend);

                    // Friend started a new game (or a different game)
                    if (notifyGameStart && !string.IsNullOrEmpty(currentGame) &&
                        !string.Equals(currentGame, prev.CurrentGame, StringComparison.OrdinalIgnoreCase))
                        NotificationService.ShowFriendGameStartNotification(friend, currentGame);
                }

                _lastKnownFriendPresence[friend] = (isOnline, currentGame);
            }
            catch { /* skip individual friend on error */ }
        }

        _friendPresenceInitialized = true;
    }

    // ── Offline reconnect timer ───────────────────────────────────────────────

    /// <summary>Interval used for both the offline reconnect timer and the online sync-check timer.</summary>
    private static readonly TimeSpan PeriodicCheckInterval = TimeSpan.FromMinutes(5);

    private static bool BackgroundSyncChecksEnabled()
        => Services.AppSettingsService.Load().EnableBackgroundSyncChecks;

    private static bool BackgroundMetadataCachingEnabled()
        => Services.AppSettingsService.Load().EnableBackgroundMetadataCaching;

    /// <summary>
    /// Starts a background timer that fires every 5 minutes while the app is in Offline
    /// Mode.  On each tick it performs a lightweight connectivity check; if the server is
    /// reachable again the session is restored, local caches are refreshed, pending changes
    /// are flushed, and the timer is stopped.
    /// </summary>
    /// <summary>
    /// Turns the current offline account into a real site account: registers it, moves the local data to the
    /// final username, uploads the local library and playtime, then reloads as an online session.
    /// Returns an error message to show, or null on success.
    /// </summary>
    private async Task<string?> ActivateLocalAccountAsync(string newName, string email, string password)
    {
        string? oldName = _profile?.Username;
        if (!LocalAccountService.IsLocal(oldName)) return "This account is already active.";
        string? invalid = LocalAccountService.ValidateUsername(newName);
        if (invalid != null) return invalid;
        if (string.IsNullOrWhiteSpace(email) || !email.Contains('@')) return "Enter a valid email address.";
        if (password.Length < 8) return "Password must be at least 8 characters.";
        newName = newName.Trim();

        UserProfile profile;
        try { profile = await _client.RegisterAsync(newName, email.Trim(), password); }
        catch (GameOsException ex) when (ex.StatusCode == 409
            || ex.Message.Contains("taken", StringComparison.OrdinalIgnoreCase)
            || ex.Message.Contains("exist", StringComparison.OrdinalIgnoreCase)
            || ex.Message.Contains("already", StringComparison.OrdinalIgnoreCase))
        { return $"The username '{newName}' is already used by another account. Change your username above and try again."; }
        catch (GameOsException ex) { return ex.Message; }
        catch (Exception ex) { return $"Couldn't reach the server: {ex.Message}"; }

        var localLibrary = _library.ToList();
        LocalAccountService.RenameData(oldName!, profile.Username, UserDataService.DataRoot);
        LocalAccountService.Remove(oldName!);
        PlaytimeService.SetCurrentUser(profile.Username);
        MediaStatsService.SetCurrentUser(profile.Username);
        Services.StoreAccountsService.SetCurrentUser(profile.Username);
        _sessionCache.SaveSession(new CachedSession
        {
            Username = profile.Username, Email = profile.Email, Token = _client.Token ?? "",
            AvatarColor = "#1e90ff", SavedAt = DateTime.UtcNow.ToString("o"), RememberMe = true,
        });

        try
        {
            await FlushPendingChangesAsync(profile.Username);
            var cloud = await _client.GetGamesAsync();
            var cloudKeys = new HashSet<string>(cloud.Select(g => $"{g.Platform}||{g.Title}".ToLowerInvariant()));
            foreach (var g in localLibrary.Where(g => cloudKeys.Add($"{g.Platform}||{g.Title}".ToLowerInvariant())))
            {
                try { await _client.AddGameAsync(g); } catch (Exception ex) { DevLogService.Log($"[Activate] AddGame '{g.Title}' failed: {ex.Message}"); }
            }
            foreach (var g in localLibrary.Where(g => g.PlaytimeMinutes > 0))
            {
                try { await _client.UpdateGamePlaytimeAsync(g.Platform, g.Title, g.PlaytimeMinutes, DateTime.UtcNow.ToString("o")); }
                catch (Exception ex) { DevLogService.Log($"[Activate] Playtime '{g.Title}' failed: {ex.Message}"); }
            }
            var games = await _client.GetGamesAsync();
            var achievements = await _client.GetAchievementsAsync();
            Avalonia.Threading.Dispatcher.UIThread.Post(() => OnLoginSuccess(profile, games, achievements, false));
            return null;
        }
        catch (Exception ex)
        {
            DevLogService.Log($"[Activate] Sync failed: {ex.Message}");
            return $"Account created as '{profile.Username}', but syncing failed ({ex.Message}). Sign in again to finish syncing.";
        }
    }

    private void StartOfflineReconnectTimer()
    {
        _offlineReconnectTimer?.Dispose();
        _offlineReconnectTimer = new Timer(_ =>
        {
            Task.Run(async () =>
            {
                try   { await TryReconnectAsync().ConfigureAwait(false); }
                catch { /* reconnect attempt failure is non-fatal */ }
            });
        }, null, PeriodicCheckInterval, PeriodicCheckInterval);

        System.Diagnostics.Debug.WriteLine(
            "[Reconnect] Offline reconnect timer started (every 5 minutes).");
    }

    private void StopOfflineReconnectTimer()
    {
        _offlineReconnectTimer?.Dispose();
        _offlineReconnectTimer = null;
    }

    /// <summary>
    /// Called by the offline reconnect timer.  Checks server connectivity; if online,
    /// restores the session, re-fetches user data, saves the updated local cache, flushes
    /// the pending-changes queue, and starts online-only background services.
    /// </summary>
    private async Task TryReconnectAsync()
    {
        if (!IsOfflineMode) return;

        var username = _profile?.Username;
        if (string.IsNullOrEmpty(username)) return;

        System.Diagnostics.Debug.WriteLine(
            $"[Reconnect] Checking connectivity for '{username}'...");

        try
        {
            // Lightweight connectivity check — does not transfer user data
            bool connected = await _client.CheckHealthAsync().ConfigureAwait(false);
            if (!connected)
            {
                System.Diagnostics.Debug.WriteLine("[Reconnect] Still offline — no server response.");
                return;
            }

            // Server is reachable — try to restore the session using the saved token
            var session = _sessionCache.GetSession(username);
            var token   = session?.Token ?? "";

            UserProfile profile;
            if (!string.IsNullOrEmpty(token))
            {
                profile = await _client.RestoreSessionAsync(token, username).ConfigureAwait(false);
            }
            else
            {
                // No saved token — server is reachable but we cannot silently re-auth.
                // Transition out of offline mode and let the user sign in again.
                System.Diagnostics.Debug.WriteLine(
                    "[Reconnect] Server reachable but no saved token — returning to login.");
                Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                {
                    StopOfflineReconnectTimer();
                    IsOfflineMode = false;
                },
                Avalonia.Threading.DispatcherPriority.Background);
                return;
            }

            var games        = await _client.GetGamesAsync().ConfigureAwait(false);
            var achievements = await _client.GetAchievementsAsync().ConfigureAwait(false);

            System.Diagnostics.Debug.WriteLine(
                $"[Reconnect] Online! Restored session for '{username}'. " +
                $"Fetched {games.Count} games, {achievements.Count} achievements.");

            // Enrich platforms
            foreach (var g in games)
                g.Platform = Models.PlatformHelper.NormalizePlatform(g.Platform);

            // Apply stored local playtime to the fresh games list so that sessions played
            // on this device before going offline are not lost when the library reloads.
            PlaytimeService.ApplyStoredPlaytime(games);

            // Re-apply Steam cached games so they are never lost on reconnect.
            ReapplySteamCachedGames(games);

            // Prepare dashboard cards here (background thread) so the UI thread only applies them.
            var preparedCards = GetDashboardCards();
            // Update in-memory state and save fresh cache on UI thread
            var capturedProfile = profile;
            Avalonia.Threading.Dispatcher.UIThread.Post(() =>
            {
                _profile      = capturedProfile;
                _library      = games;
                _achievements = achievements;
                IsOfflineMode = false;

                DashboardVm.Load(_profile, _library, _achievements, preparedCards);
                ApplyLocalCovers(DashboardVm.RecentLocalGames);
                LibraryVm.Load(_library);
                StoreVm.Load(GameCatalog.Store, _library, _profile, _client, _client.IsAdmin);
                ProfileVm.Load(_profile, _library, _achievements, _client.IsAdmin);
            },
                Avalonia.Threading.DispatcherPriority.Background);

            // Persist fresh cache so the next offline session is up to date
            _offlineCache.Save(username, profile, games, achievements);

            // Flush offline mutations now that we are back online
            _ = FlushPendingChangesAsync(username);

            // Stop reconnect timer and start online-only services
            StopOfflineReconnectTimer();
            _ = _client.UpdatePresenceAsync();
            StartPresenceHeartbeat();
            if (BackgroundSyncChecksEnabled())
                StartSyncCheckTimer();
            if (Services.AppSettingsService.Load().AppAutoUpdate)
            {
                _ = CheckForLauncherUpdateAsync();
                StartLauncherUpdateTimer();
            }
            if (BackgroundSyncChecksEnabled())
                StartHeartbeatPoller();
            StartMessagePolling();

            // Apply cloud playtime so any sessions played on other devices while this one
            // was offline are immediately visible after reconnecting.
            _ = ApplyCloudPlaytimeAsync(games);

            // Re-sync per-game achievement data from cloud in case the device came back
            // online after another device added new achievements.
            _ = BackgroundSyncPerGameAchievementsFromCloudAsync();

            // Enrich library in the background
            _ = Task.Run(() => EnrichLibraryFromDatabaseAsync(games));

            System.Diagnostics.Debug.WriteLine(
                $"[Reconnect] Transitioned to online mode for '{username}'.");
        }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine(
                $"[Reconnect] Attempt failed: {ex.Message}");
        }
    }

    // ── Periodic online sync-check timer ──────────────────────────────────────

    /// <summary>
    /// Starts a background timer that fires every 5 minutes while the app is Online.
    /// On each tick it checks whether the remote user data or Games.Database files have
    /// changed; if so the local caches are updated and the UI is refreshed.
    /// </summary>
    private void StartSyncCheckTimer()
    {
        _syncCheckTimer?.Dispose();
        _syncCheckTimer = new Timer(_ =>
        {
            Task.Run(async () =>
            {
                try   { await TryRefreshUserDataAsync().ConfigureAwait(false); }
                catch { /* sync check failure is non-fatal */ }
            });
        }, null, PeriodicCheckInterval, PeriodicCheckInterval);

        System.Diagnostics.Debug.WriteLine(
            "[SyncCheck] Online sync-check timer started (every 5 minutes).");
    }

    private void StopSyncCheckTimer()
    {
        _syncCheckTimer?.Dispose();
        _syncCheckTimer = null;
    }

    // ── Periodic launcher update timer ───────────────────────────────────────

    private static readonly TimeSpan LauncherUpdateInterval = TimeSpan.FromHours(12);

    private void StartLauncherUpdateTimer()
    {
        _launcherUpdateTimer?.Dispose();
        _launcherUpdateTimer = new Timer(_ =>
        {
            Task.Run(async () =>
            {
                try   { await CheckForLauncherUpdateAsync().ConfigureAwait(false); }
                catch { /* launcher update failure is non-fatal */ }
            });
        }, null, LauncherUpdateInterval, LauncherUpdateInterval);

        DevLogService.Log("[LauncherUpdate] Periodic launcher update timer started (every 12 hours).");
    }

    private void StopLauncherUpdateTimer()
    {
        _launcherUpdateTimer?.Dispose();
        _launcherUpdateTimer = null;
    }

    // ── Sync-signal heartbeat poller ──────────────────────────────────────────

    private static readonly TimeSpan HeartbeatInterval = TimeSpan.FromSeconds(30);

    /// <summary>
    /// Starts a 30-second poller that reads the tiny sync-signal.json file.
    /// When <c>lastActivityAt</c> advances (written by Device A after a session ends)
    /// this device immediately re-fetches activity, playtime, and recently-played data
    /// instead of waiting up to 5 minutes for the full sync-check timer.
    /// </summary>
    private void StartHeartbeatPoller()
    {
        _heartbeatPoller?.Dispose();
        _heartbeatPoller = new Timer(_ =>
        {
            Task.Run(async () =>
            {
                try   { await OnHeartbeatTickAsync().ConfigureAwait(false); }
                catch (Exception ex)
                {
                    System.Diagnostics.Debug.WriteLine(
                        $"[Heartbeat] Tick failed (non-fatal): {ex.Message}");
                }
            });
        }, null, HeartbeatInterval, HeartbeatInterval);

        System.Diagnostics.Debug.WriteLine(
            "[Heartbeat] Sync-signal poller started (every 30 seconds).");
    }

    private void StopHeartbeatPoller()
    {
        _heartbeatPoller?.Dispose();
        _heartbeatPoller = null;
    }

    /// <summary>
    /// Called every 30 seconds by the heartbeat poller.  Reads sync-signal.json and,
    /// when the <c>lastActivityAt</c> timestamp has advanced beyond the last known
    /// value, immediately triggers a full data refresh (activity log + playtime +
    /// recently-played) without waiting for the 5-minute sync-check timer.
    /// </summary>
    private async Task OnHeartbeatTickAsync()
    {
        if (IsOfflineMode) return;
        if (string.IsNullOrEmpty(_profile?.Username)) return;

        var latest = await _client.ReadSyncSignalAsync().ConfigureAwait(false);

        if (string.IsNullOrEmpty(latest)) return;

        // First tick: seed the known value without triggering a refresh
        if (_lastKnownSyncSignal == null)
        {
            _lastKnownSyncSignal = latest;
            System.Diagnostics.Debug.WriteLine(
                $"[Heartbeat] Seeded sync-signal: {latest}");
            return;
        }

        // ISO 8601 strings produced by DateTime.ToString("o") / DateTimeOffset.ToString("o")
        // sort lexicographically in the same order as chronologically, so a plain ordinal
        // string comparison correctly identifies which timestamp is newer.
        if (string.Compare(latest, _lastKnownSyncSignal, StringComparison.Ordinal) <= 0)
            return;

        System.Diagnostics.Debug.WriteLine(
            $"[Heartbeat] Sync-signal advanced ({_lastKnownSyncSignal} → {latest}). " +
            "Triggering immediate refresh.");

        _lastKnownSyncSignal = latest;

        // Perform the same refresh that TryRefreshUserDataAsync does — re-fetch games,
        // achievements, and apply cloud playtime so the dashboard is up-to-date instantly.
        await TryRefreshUserDataAsync().ConfigureAwait(false);
        await ApplyCloudPlaytimeAsync(_library).ConfigureAwait(false);
    }

    private async Task RequestManualSyncAsync()
    {
        var cts = new CancellationTokenSource();
        // Hard timeout: cancel the sync after 30 seconds so the UI is never
        // indefinitely stuck in the "Syncing…" state due to a slow server.
        cts.CancelAfter(TimeSpan.FromSeconds(30));

        var previous = Interlocked.Exchange(ref _manualSyncCts, cts);
        if (previous != null)
        {
            try { previous.Cancel(); }
            catch (ObjectDisposedException) { }
            try { previous.Dispose(); }
            catch (ObjectDisposedException) { }
        }

        if (!await _manualSyncSemaphore.WaitAsync(0).ConfigureAwait(false))
        {
            cts.Dispose();
            return;
        }

        try
        {
            await Task.Run(async () =>
            {
                if (!cts.IsCancellationRequested)
                    await TryRefreshUserDataAsync().ConfigureAwait(false);
            }, cts.Token).ConfigureAwait(false);

            if (!cts.IsCancellationRequested)
            {
                _lastSyncedAt = DateTime.UtcNow;
                Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                    SettingsVm.LastSyncedLabel = FormatLastSyncedLabel(_lastSyncedAt),
                Avalonia.Threading.DispatcherPriority.Background);
            }
        }
        catch (OperationCanceledException)
        {
            // Timed out or cancelled — update the label so the user knows
            Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                SettingsVm.LastSyncedLabel = "Last sync: timed out — try again",
                Avalonia.Threading.DispatcherPriority.Background);
        }
        finally
        {
            _manualSyncSemaphore.Release();
            if (ReferenceEquals(_manualSyncCts, cts))
                _manualSyncCts = null;
            cts.Dispose();
        }
    }

    private void StartExophasePollingForSession(
        System.Diagnostics.Process proc,
        string title,
        string platform,
        string exophaseUrl,
        string? titleId)
    {
        if (!_client.IsAuthenticated || string.IsNullOrWhiteSpace(exophaseUrl))
            return;

        if (string.IsNullOrWhiteSpace(AppSettingsService.Load().ExophaseProfileId))
            return;

        string key = $"{platform.ToLowerInvariant()}||{title.ToLowerInvariant()}";
        StopExophasePolling(platform, title);

        var cts = new CancellationTokenSource();
        if (!_exophasePollers.TryAdd(key, cts))
        {
            cts.Dispose();
            return;
        }

        _ = Task.Run(async () =>
        {
            try
            {
                while (!cts.Token.IsCancellationRequested)
                {
                    try
                    {
                        if (proc.HasExited) break;
                    }
                    catch (InvalidOperationException)
                    {
                        break;
                    }

                    int changes = await SyncExophaseNowAsync(
                        exophaseUrl,
                        platform,
                        title,
                        titleId,
                        "poll",
                        cts.Token).ConfigureAwait(false);

                    if (changes > 0)
                    {
                        await TryRefreshUserDataAsync().ConfigureAwait(false);
                    }

                    await Task.Delay(ExophasePollInterval, cts.Token).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) { }
            catch { /* best-effort */ }
            finally
            {
                if (_exophasePollers.TryRemove(key, out var removed))
                    removed.Dispose();
            }
        }, cts.Token);
    }

    private async Task RequestManualExophaseSyncAsync(
        string exophaseUrl,
        string platform,
        string title,
        string? titleId)
    {
        if (string.IsNullOrWhiteSpace(exophaseUrl)) return;
        int changes = await SyncExophaseNowAsync(
            exophaseUrl, platform, title, titleId, "manual", CancellationToken.None)
            .ConfigureAwait(false);

        if (changes > 0)
        {
            await TryRefreshUserDataAsync().ConfigureAwait(false);

            // Re-stamp the currently-open achievement list with freshly-synced
            // Exophase unlocks so the user sees updated state without reopening the page.
            Avalonia.Threading.Dispatcher.UIThread.Post(() =>
            {
                if (DetailVm is null) return;
                if (!string.Equals(DetailVm.Title, title, StringComparison.OrdinalIgnoreCase))
                    return;

                var merged = DetailVm.Achievements
                    .Select(a =>
                    {
                        if (!string.IsNullOrEmpty(a.UnlockedAt)) return a;
                        var cloud = _achievements.FirstOrDefault(ca =>
                            string.Equals(ca.GameTitle, title, StringComparison.OrdinalIgnoreCase) &&
                            (string.Equals(ca.AchievementId, a.AchievementId, StringComparison.OrdinalIgnoreCase) ||
                             string.Equals(ca.Name, a.Name, StringComparison.OrdinalIgnoreCase)));
                        if (cloud != null && !string.IsNullOrEmpty(cloud.UnlockedAt))
                            a.UnlockedAt = cloud.UnlockedAt;
                        return a;
                    })
                    .ToList();

                if (merged.Count > 0)
                    DetailVm.PopulateAchievements(merged);
            },
                Avalonia.Threading.DispatcherPriority.Background);

        }
    }

    private async Task<int> SyncExophaseNowAsync(
        string exophaseUrl,
        string platform,
        string title,
        string? titleId,
        string reason,
        CancellationToken ct)
    {
        try
        {
            var settings = AppSettingsService.Load();
            string profileId = NormaliseExophaseProfileId(settings.ExophaseProfileId ?? "");
            if (string.IsNullOrEmpty(profileId))
            {
                DevLogService.Log($"[Exophase] Skipped sync ({reason}) for {title} ({platform}) — profile ID not configured.");
                return 0;
            }
            string resolvedExophaseUrl = ResolveExophaseUrlForProfile(exophaseUrl, profileId);

            string resolvedTitleId = titleId
                ?? _library.FirstOrDefault(g =>
                    string.Equals(g.Platform, platform, StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(g.Title, title, StringComparison.OrdinalIgnoreCase))
                    ?.TitleId
                ?? "";

            // Preferred: read the page with the built-in browser engine (real rendering, #profile progress, no bot block).
            var scraped = await Views.ExophaseScraper.ScrapeAsync(resolvedExophaseUrl, ct).ConfigureAwait(false);
            if (scraped != null)
            {
                int merged = await MergeExophaseItemsAsync(platform, title, scraped).ConfigureAwait(false);
                DevLogService.Log($"[Exophase] Browser scrape ({reason}) for {title} ({platform}) — {scraped.Count} listed, {merged} newly unlocked.");
                return merged;
            }
            DevLogService.Log($"[Exophase] Browser scrape found no list for {title}; falling back to server sync.");

            int changes = await _client.SyncExophaseAchievementsAsync(
                resolvedExophaseUrl,
                platform,
                title,
                string.IsNullOrWhiteSpace(resolvedTitleId) ? null : resolvedTitleId,
                profileId,
                ct).ConfigureAwait(false);

            if (changes > 0)
                DevLogService.Log($"[Exophase] Sync succeeded ({reason}) for {title} ({platform}) — {changes} achievement changes.");
            else
                DevLogService.Log($"[Exophase] Sync completed ({reason}) for {title} ({platform}) — no changes.");

            return changes;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            DevLogService.Log($"[Exophase] Sync failed ({reason}) for {title} ({platform}): {ex.Message}");
            return 0;
        }
    }

    /// <summary>Merges unlocked Exophase entries into the local/cloud achievements; returns how many were new.</summary>
    private async Task<int> MergeExophaseItemsAsync(string platform, string title, List<Views.ExophaseItem> items)
    {
        if (DetailVm.OnRequestAchievementUnlockAsync == null) return 0;
        bool detailMatches = string.Equals(DetailVm.Title, title, StringComparison.OrdinalIgnoreCase);
        int added = 0;
        for (int i = 0; i < items.Count; i++)
        {
            var item = items[i];
            if (!item.Unlocked || string.IsNullOrWhiteSpace(item.Name)) continue;

            bool alreadyUnlocked = _achievements.Any(a =>
                string.Equals(a.Platform, platform, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(a.GameTitle, title, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(a.Name, item.Name, StringComparison.OrdinalIgnoreCase) &&
                !string.IsNullOrEmpty(a.UnlockedAt));
            if (alreadyUnlocked) continue;

            // Prefer the existing template's id for this name; Exophase has no ids of its own (1-based position).
            string id = (i + 1).ToString();
            string? icon = string.IsNullOrWhiteSpace(item.Icon) ? null : item.Icon;
            if (detailMatches)
            {
                var tpl = DetailVm.Achievements.FirstOrDefault(a => string.Equals(a.Name, item.Name, StringComparison.OrdinalIgnoreCase));
                if (tpl != null)
                {
                    if (!string.IsNullOrEmpty(tpl.UnlockedAt)) continue;
                    id = tpl.AchievementId;
                    icon ??= tpl.IconUrl;
                }
            }
            await DetailVm.OnRequestAchievementUnlockAsync(platform, title, id, item.Name, icon).ConfigureAwait(false);
            added++;
        }
        return added;
    }

    private static string NormaliseExophaseProfileId(string profileId)
    {
        var trimmed = (profileId ?? "").Trim();
        if (string.IsNullOrEmpty(trimmed))
            return "";
        return trimmed.StartsWith("#", StringComparison.Ordinal) ? trimmed : $"#{trimmed}";
    }

    private static string ResolveExophaseUrlForProfile(string exophaseUrl, string profileId)
    {
        if (string.IsNullOrWhiteSpace(exophaseUrl))
            return exophaseUrl;

        var normalisedProfileId = NormaliseExophaseProfileId(profileId);
        if (string.IsNullOrEmpty(normalisedProfileId))
            return exophaseUrl;

        var profileDigits = normalisedProfileId.TrimStart('#');
        var resolved = exophaseUrl
            .Replace("#$UserID", normalisedProfileId, StringComparison.OrdinalIgnoreCase)
            .Replace("$UserID", profileDigits, StringComparison.OrdinalIgnoreCase)
            .Replace("{#UserID}", normalisedProfileId, StringComparison.OrdinalIgnoreCase)
            .Replace("{UserID}", profileDigits, StringComparison.OrdinalIgnoreCase)
            .Replace("#$ExoID", normalisedProfileId, StringComparison.OrdinalIgnoreCase)
            .Replace("$ExoID", profileDigits, StringComparison.OrdinalIgnoreCase)
            .Replace("{#ExoID}", normalisedProfileId, StringComparison.OrdinalIgnoreCase)
            .Replace("{ExoID}", profileDigits, StringComparison.OrdinalIgnoreCase);

        if (!Uri.TryCreate(resolved, UriKind.Absolute, out var parsedUrl))
            return resolved;

        if (!(string.Equals(parsedUrl.Host, "exophase.com", StringComparison.OrdinalIgnoreCase) ||
              parsedUrl.Host.EndsWith(".exophase.com", StringComparison.OrdinalIgnoreCase)))
            return resolved;

        if (!string.IsNullOrEmpty(parsedUrl.Fragment))
            return resolved;

        try
        {
            var builder = new UriBuilder(parsedUrl)
            {
                Fragment = profileDigits
            };
            return builder.Uri.ToString();
        }
        catch
        {
            return resolved;
        }
    }

    private void StopExophasePolling(string platform, string title)
    {
        string key = $"{platform.ToLowerInvariant()}||{title.ToLowerInvariant()}";
        if (_exophasePollers.TryRemove(key, out var cts))
        {
            cts.Cancel();
            cts.Dispose();
        }
    }

    /// <summary>
    /// Checks GitHub Releases for a newer version of the Game.OS launcher.
    /// When a new release is found, the update asset is downloaded to the exe directory.
    /// If AcceptAutoUpdate is enabled, shows an "Update available" dialog.
    /// Otherwise, applies the update silently based on UpdateOnStart/UpdateOnExit settings.
    /// Runs silently in the background; all errors are swallowed.
    /// </summary>
    private async Task CheckForLauncherUpdateAsync()
    {
        try
        {
            // Always write/refresh Version.json next to the exe on login.
            Services.LauncherUpdateService.WriteVersionJson();

            var settings = Services.AppSettingsService.Load();
            if (!settings.AppAutoUpdate) return;

            var result = await Services.LauncherUpdateService
                .CheckForAppUpdateAsync()
                .ConfigureAwait(false);

            DevLogService.Log(
                $"[LauncherUpdate] Status={result.Status} Tag={result.Tag ?? "—"} File={result.FilePath ?? "—"}");

            if (result.Status == Services.UpdateCheckStatus.Downloaded ||
                result.Status == Services.UpdateCheckStatus.AlreadyDownloaded)
            {
                string tag = result.Tag ?? "new version";

                // Show prompt if AcceptAutoUpdate is enabled; otherwise apply silently on start.
                if (settings.AcceptAutoUpdate)
                {
                    // Post the prompt to the UI thread via SettingsVm action or notification.
                    if (SettingsVm.ShowUpdatePromptAction != null)
                    {
                        bool updateNow = await Avalonia.Threading.Dispatcher.UIThread
                            .InvokeAsync(() => SettingsVm.ShowUpdatePromptAction(tag))
                            .ConfigureAwait(false);

                        if (updateNow && result.FilePath != null)
                        {
                            Services.LauncherUpdateService.LaunchUpdater(
                                result.FilePath, _profile?.Username);
                        }
                    }
                    else
                    {
                        // Fallback: notify via toast
                        string fileName = result.FilePath != null
                            ? System.IO.Path.GetFileName(result.FilePath) : "";
                        string body = string.IsNullOrEmpty(fileName)
                            ? $"Game.OS {tag} downloaded. Restart to apply."
                            : $"Game.OS {tag} downloaded ({fileName}). Restart to apply.";
                        Services.NotificationService.ShowDeveloperNotification(
                            "🔄  Update Ready", body);
                    }
                }
                else if (settings.UpdateOnStart && result.FilePath != null)
                {
                    // Silent auto-update on start
                    Services.LauncherUpdateService.LaunchUpdater(
                        result.FilePath, _profile?.Username);
                }
                else
                {
                    // Notify without auto-applying
                    string fileName = result.FilePath != null
                        ? System.IO.Path.GetFileName(result.FilePath) : "";
                    string body = string.IsNullOrEmpty(fileName)
                        ? $"Game.OS {tag} downloaded. Restart to apply."
                        : $"Game.OS {tag} downloaded ({fileName}). Restart to apply.";
                    Services.NotificationService.ShowDeveloperNotification(
                        "🔄  Update Ready", body);
                }
            }
        }
        catch { /* best-effort — update check must never crash the app */ }
    }

    /// <summary>
    /// Shows an "Update available" dialog on the UI thread and returns true when the
    /// user chooses to update now.  Must be called from the UI thread (or via Dispatcher).
    /// The implementation raises a notification and uses a simple in-app message box
    /// via <see cref="ShowUpdateDialogRequested"/> so the View can display it.
    /// </summary>
    private async Task<bool> ShowUpdateAvailableDialogAsync(string versionTag)
    {
        if (ShowUpdateDialogRequested == null) return false;
        return await ShowUpdateDialogRequested(versionTag).ConfigureAwait(false);
    }

    /// <summary>
    /// Raised by <see cref="ShowUpdateAvailableDialogAsync"/> to show a dialog in the View layer.
    /// Returns true when the user clicks "Update Now".
    /// </summary>
    public Func<string, Task<bool>>? ShowUpdateDialogRequested { get; set; }

    /// <summary>
    /// Called by the online sync-check timer.  Re-fetches the logged-in user's games
    /// and achievements from the server; if they differ from the current in-memory data
    /// the local cache and UI are updated.  Also triggers a Games.Database staleness check.
    /// If the network is unavailable, the app transitions to Offline Mode.
    /// </summary>
    private async Task TryRefreshUserDataAsync()
    {
        if (IsOfflineMode) return;

        var username = _profile?.Username;
        if (string.IsNullOrEmpty(username)) return;
        if (!await _syncRefreshSemaphore.WaitAsync(0).ConfigureAwait(false))
            return;

        try
        {
            System.Diagnostics.Debug.WriteLine(
                $"[SyncCheck] Checking for remote userdata updates for '{username}'...");

            try
            {
                var games        = await _client.GetGamesAsync().ConfigureAwait(false);
                var achievements = await _client.GetAchievementsAsync().ConfigureAwait(false);

                bool gamesChanged = !GamesListEqual(_library, games);
                // Only treat achievements as changed when the server returned a non-empty list.
                // An empty response (count == 0) almost always signals a transient API error;
                // treating it as "unchanged" prevents the dashboard from resetting to "0 Achievements".
                bool achvChanged  = achievements.Count > 0 && achievements.Count != _achievements.Count;

                // Also detect when another device has updated a game's playtime/lastPlayedAt
                // in games.json (written by UpdateGamePlaytimeAsync on session end).
                bool playtimeChanged = !gamesChanged && GamesPlaytimeChanged(_library, games);

                // Detect newly-unlocked achievements and log them to the activity feed
                if (achvChanged && achievements.Count > _achievements.Count)
                    _ = DetectAndLogNewAchievementsAsync(_achievements, achievements);

                var effectiveAchievements = achievements.Count > 0 ? achievements : _achievements;

                if (gamesChanged || achvChanged || playtimeChanged)
                {
                    System.Diagnostics.Debug.WriteLine(
                        $"[SyncCheck] Remote userdata changed for '{username}' " +
                        $"(games: {(gamesChanged ? "changed" : "same")}, " +
                        $"achievements: {(achvChanged ? "changed" : "same")}, " +
                        $"playtime: {(playtimeChanged ? "changed" : "same")}). Updating local cache.");

                    foreach (var g in games)
                        g.Platform = Models.PlatformHelper.NormalizePlatform(g.Platform);

                    // Re-apply local playtime to the freshly fetched games (the server only stores
                    // game metadata, not playtime — without this the dashboard shows zero playtime
                    // every time the periodic sync refreshes the library list).
                    PlaytimeService.ApplyStoredPlaytime(games);

                    // Re-apply Steam cached games as a fallback so titles are never lost while
                    // background cloud sync catches up on freshly imported Steam libraries.
                    ReapplySteamCachedGames(games);
                    MergeAchievementsIntoLibrary(games, effectiveAchievements);

                    _library = games;
                    // Guard: never replace the in-memory achievement list with an empty server
                    // response — a zero-count result is almost always a transient API error.
                    if (achievements.Count > 0)
                        _achievements = achievements;

                    _offlineCache.Save(username, _profile ?? new Models.UserProfile(), games,
                        achievements.Count > 0 ? achievements : _achievements);

                    // Only refresh the library immediately; the dashboard will be refreshed by
                    // ApplyCloudPlaytimeAsync (called below) once cloud playtime has been applied,
                    // so the dashboard always shows the correct playtime total rather than the
                    // server-only (local-playtime-only) value that exists at this point.
                    //
                    // Optimisation: when only playtime/last-played values changed (game titles and
                    // platforms are the same) avoid a full rebuild of all library cards — just
                    // update the PlaytimeLabel on the existing cards.  This prevents the UI from
                    // freezing every 5-minute sync tick when the library is large.
                    var capturedGames = games;
                    if (playtimeChanged && !gamesChanged && !achvChanged)
                    {
                        Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                        {
                            LibraryVm.UpdatePlaytimeLabels(capturedGames);
                        }, Avalonia.Threading.DispatcherPriority.Background);
                    }
                    else
                    {
                        Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                        {
                            LibraryVm.Load(_library);
                        },
                Avalonia.Threading.DispatcherPriority.Background);
                    }
                    _ = RefreshMyGamesAchievementLabelsAsync();
                }
                else
                {
                    System.Diagnostics.Debug.WriteLine(
                        $"[SyncCheck] Remote userdata unchanged for '{username}' — skipping update.");
                }

                // Always refresh cloud playtime so that sessions played on another device are
                // reflected on this one without requiring a full sign-out/sign-in cycle.
                // This runs on every sync-check tick (every 5 minutes) and is lightweight
                // since it only reads the activity log and updates in-memory game objects.
                _ = ApplyCloudPlaytimeAsync(_library);

                // Self-healing: ensure the cloud library always contains all Steam games
                // from the local cache (rate-limited to once per hour).
                _ = TryHealLibraryFromSteamCacheAsync(_library);

                // Track last sync time for the Settings label
                _lastSyncedAt = DateTime.UtcNow;
                Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                    SettingsVm.LastSyncedLabel = FormatLastSyncedLabel(_lastSyncedAt),
                Avalonia.Threading.DispatcherPriority.Background);

                // Also check Games.Database for updated platform JSON files (respects AutoUpdate preference)
                if (Services.AppSettingsService.Load().AutoUpdate)
                    _ = Services.GitHubDataService.CheckForUpdatesAsync();
            }
            catch (System.Net.Http.HttpRequestException ex)
            {
                // Network lost — transition to Offline Mode and start the reconnect timer
                System.Diagnostics.Debug.WriteLine(
                    $"[SyncCheck] Network lost: {ex.Message}. Switching to Offline Mode.");

                Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                {
                    IsOfflineMode = true;
                    StopLauncherUpdateTimer();
                    StopSyncCheckTimer();
                    StopHeartbeatPoller();
                    _messagePoller?.Dispose();
                    _messagePoller = null;
                    _presenceTimer?.Dispose();
                    _presenceTimer = null;
                    StartOfflineReconnectTimer();
                },
                Avalonia.Threading.DispatcherPriority.Background);
            }
            catch (Exception ex)
            {
                System.Diagnostics.Debug.WriteLine($"[SyncCheck] Sync check failed: {ex.Message}");
            }
        }
        finally
        {
            _syncRefreshSemaphore.Release();
        }
    }

    /// <summary>
    /// Compares two game lists by title+platform set membership.
    /// Returns <c>true</c> when both lists contain exactly the same games.
    /// </summary>
    private static bool GamesListEqual(List<Game> a, List<Game> b)
    {
        if (a.Count != b.Count) return false;
        var aSet = new HashSet<string>(
            a.Select(g => $"{g.Platform?.ToLowerInvariant()}|{g.Title?.ToLowerInvariant()}"),
            StringComparer.Ordinal);
        return b.All(g => aSet.Contains(
            $"{g.Platform?.ToLowerInvariant()}|{g.Title?.ToLowerInvariant()}"));
    }

    /// <summary>
    /// Re-applies Steam-cached games (from SteamGames.json) into the given list.
    /// Called after every library replacement so Steam titles are never silently dropped
    /// while waiting for cloud <c>games.json</c> to reflect the latest Steam import.
    /// The periodic sync replaces
    /// <c>_library</c> with a fresh cloud fetch.  Uses the maximum of the already-stored
    /// playtime and the cached Steam playtime to avoid double-counting.
    /// </summary>
    private void ReapplySteamCachedGames(List<Models.Game> library)
    {
        try
        {
            var cached = Services.SteamGameImportService.LoadCached(_profile?.Username ?? "");
            if (cached.Count == 0) return;

            var existingTitles = new System.Collections.Generic.HashSet<string>(
                library.Select(g => g.Title), StringComparer.OrdinalIgnoreCase);
            var libraryByTitle = library
                .GroupBy(g => g.Title, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(grp => grp.Key, grp => grp.First(), StringComparer.OrdinalIgnoreCase);

            foreach (var sg in cached)
            {
                if (!existingTitles.Contains(sg.Name))
                {
                    library.Add(new Models.Game
                    {
                        Platform        = "PC",
                        Title           = sg.Name,
                        CoverUrl        = sg.CoverUrl,
                        AddedAt         = DateTime.UtcNow.ToString("O"),
                        PlaytimeMinutes = sg.PlaytimeMinutes,
                        TitleId         = sg.AppId.ToString(),
                        SteamAppId      = sg.AppId,
                    });
                    existingTitles.Add(sg.Name);
                }
                else if (libraryByTitle.TryGetValue(sg.Name, out var existing))
                {
                    // Stamp SteamAppId and ensure playtime is the maximum
                    if (existing.SteamAppId == null)
                        existing.SteamAppId = sg.AppId;
                    if (sg.PlaytimeMinutes > existing.PlaytimeMinutes)
                        existing.PlaytimeMinutes = sg.PlaytimeMinutes;
                }
            }
        }
        catch { /* best-effort — Steam cache re-apply failure must not block sync */ }
    }

    /// <summary>
    /// Returns <c>true</c> when any game in <paramref name="remote"/> has a newer
    /// <see cref="Game.LastPlayedAt"/> than the corresponding entry in
    /// <paramref name="current"/>.  Used to detect playtime updates written to
    /// games.json by another device so the dashboard refreshes without waiting for
    /// the full activity-log aggregation.
    /// </summary>
    private static bool GamesPlaytimeChanged(List<Game> current, List<Game> remote)
    {
        var lookup = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        foreach (var g in current)
            lookup[$"{g.Platform?.ToLowerInvariant()}|{g.Title?.ToLowerInvariant()}"] = g.LastPlayedAt;

        foreach (var g in remote)
        {
            if (string.IsNullOrEmpty(g.LastPlayedAt)) continue;
            var key = $"{g.Platform?.ToLowerInvariant()}|{g.Title?.ToLowerInvariant()}";
            if (!lookup.TryGetValue(key, out var existing) ||
                string.Compare(g.LastPlayedAt, existing, StringComparison.Ordinal) > 0)
                return true;
        }
        return false;
    }

    /// <summary>
    /// Compares the previous achievements list against the newly fetched one,
    /// logs any newly-unlocked entries to the cloud activity feed via
    /// <see cref="BackendApiService.LogAchievementUnlockAsync"/>, and caches
    /// achievement icons for new unlocks.
    /// </summary>
    private async Task DetectAndLogNewAchievementsAsync(
        List<Achievement> previous, List<Achievement> current)
    {
        try
        {
            // Build a set of already-known unlocked achievements
            var known = new HashSet<string>(
                previous.Where(a => !string.IsNullOrEmpty(a.UnlockedAt))
                         .Select(a => $"{a.Platform?.ToLower()}|{a.GameTitle?.ToLower()}|{a.Name?.ToLower()}"),
                StringComparer.Ordinal);

            // Build a lookup from (platform, gameTitle) → titleId using the current library
            var titleIdLookup = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
            foreach (var g in _library)
            {
                var lk = $"{g.Platform?.ToLower()}|{g.Title?.ToLower()}";
                if (!titleIdLookup.ContainsKey(lk))
                    titleIdLookup[lk] = g.TitleId;
            }

            foreach (var ach in current)
            {
                if (string.IsNullOrEmpty(ach.UnlockedAt)) continue;

                var key = $"{ach.Platform?.ToLower()}|{ach.GameTitle?.ToLower()}|{ach.Name?.ToLower()}";
                if (known.Contains(key)) continue;

                System.Diagnostics.Debug.WriteLine(
                    $"[AchievementSync] New unlock: {ach.Name} in {ach.GameTitle} ({ach.Platform})");

                titleIdLookup.TryGetValue(
                    $"{ach.Platform?.ToLower()}|{ach.GameTitle?.ToLower()}", out var titleId);

                await _client.LogAchievementUnlockAsync(
                    ach.Platform ?? "", ach.GameTitle ?? "", titleId,
                    ach.Name ?? "", ach.IconUrl).ConfigureAwait(false);

                // Cache the achievement icon locally
                if (!string.IsNullOrEmpty(titleId) && !string.IsNullOrEmpty(ach.IconUrl))
                {
                    _ = _metadataCache.CacheAchievementIconAsync(
                        ach.Platform ?? "", titleId, ach.AchievementId, ach.IconUrl);
                }
            }
        }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine(
                $"[AchievementSync] DetectAndLogNewAchievementsAsync failed: {ex.Message}");
        }
    }

    /// <summary>
    /// Self-healing library: compares the locally cached Steam games against the current
    /// in-memory library and, if any Steam games are missing from the cloud, triggers
    /// <see cref="SyncSteamOwnedGamesToCloudAsync"/> to repair the gap.
    /// Rate-limited to once per hour so it does not hammer the cloud API on every periodic sync.
    /// Called from <see cref="TryRefreshUserDataAsync"/> after the library is refreshed.
    /// </summary>
    private async Task TryHealLibraryFromSteamCacheAsync(List<Game> library)
    {
        // Rate-limit: only run the heal check once per hour
        if ((DateTime.UtcNow - _lastSteamHealAt).TotalHours < 1) return;

        try
        {
            var cached = Services.SteamGameImportService.LoadCached(_profile?.Username ?? "");
            if (cached.Count == 0) return;

            // Build a quick lookup of PC titles already in the current library
            var cloudPcTitles = new HashSet<string>(
                library
                    .Where(g => string.Equals(g.Platform, "PC", StringComparison.OrdinalIgnoreCase))
                    .Select(g => g.Title),
                StringComparer.OrdinalIgnoreCase);

            // Check if any Steam-cached game is absent from the cloud library
            bool hasMissing = cached.Any(sg =>
                !string.IsNullOrWhiteSpace(sg.Name) && !cloudPcTitles.Contains(sg.Name));

            if (!hasMissing) return;

            // Mark the heal time before the async call so concurrent refreshes don't
            // all pile in at once even if the call is slow.
            _lastSteamHealAt = DateTime.UtcNow;

            DevLogService.Log($"[SelfHeal] Steam cache has games missing from cloud library — syncing.");
            await SyncSteamOwnedGamesToCloudAsync(cached).ConfigureAwait(false);
        }
        catch { /* best-effort — heal failure must not block periodic sync */ }
    }

        // ── Store library merge ───────────────────────────────────────────────
        /// <summary>Adds games owned on Epic/GOG/Xbox/… to the Games section, skipping titles already present (e.g. from Steam).</summary>
        private void MergeOwnedStoreGames()
        {
            var user = _profile?.Username;
            if (string.IsNullOrEmpty(user)) return;
            var owned = Services.OwnedStoreGamesService.All(user);
            if (owned.Count == 0) return;
            var newGames = new List<Models.Game>();
            lock (_library)
            {
                var known = new System.Collections.Generic.HashSet<string>(
                    _library.Select(g => Services.OwnedStoreGamesService.Normalize(g.Title)));
                foreach (var og in owned)
                {
                    string key = Services.OwnedStoreGamesService.Normalize(og.Title);
                    if (key.Length == 0 || !known.Add(key)) continue;
                    var game = new Models.Game
                    {
                        Platform = "PC", Title = og.Title, TitleId = og.Id,
                        AddedAt = DateTime.UtcNow.ToString("O"),
                    };
                    _library.Add(game);
                    newGames.Add(game);
                }
            }
            int added = newGames.Count;
            if (added == 0)
            {
                // Library may already hold the titles; still refresh so store tags/filters pick up new ownership.
                Avalonia.Threading.Dispatcher.UIThread.Post(() => LibraryVm.Load(_library),
                Avalonia.Threading.DispatcherPriority.Background);
                return;
            }
            DevLogService.Log($"[Store Merge] Added {added} store games to library.");
            _ = SyncStoreGamesToCloudAsync(user, newGames);
            Avalonia.Threading.Dispatcher.UIThread.Post(() =>
            {
                LibraryVm.Load(_library);
                ProfileVm.Load(_profile, _library, _achievements, _client.IsAdmin);
            },
                Avalonia.Threading.DispatcherPriority.Background);
        }


    /// <summary>
    /// Ensures the user's full Steam owned-game list is mirrored to cloud
    /// <c>games.json</c> so all devices share the same Steam library baseline.
    /// Existing entries are skipped; only missing titles are added.
    /// </summary>
    /// <summary>Uploads newly merged store games to the Game OS account (queued offline when the backend is unreachable).</summary>
    private async Task SyncStoreGamesToCloudAsync(string username, List<Models.Game> games)
    {
        try
        {
            bool online = await _client.CheckHealthAsync().ConfigureAwait(false);
            if (!online)
            {
                foreach (var g in games) _pendingChanges.EnqueueAddGame(username, g);
                return;
            }
            var cloudTitles = new HashSet<string>(
                (await _client.GetGamesAsync().ConfigureAwait(false))
                    .Where(g => string.Equals(g.Platform, "PC", StringComparison.OrdinalIgnoreCase))
                    .Select(g => Services.OwnedStoreGamesService.Normalize(g.Title)));
            int added = 0;
            foreach (var g in games)
            {
                if (!cloudTitles.Add(Services.OwnedStoreGamesService.Normalize(g.Title))) continue;
                try { await _client.AddGameAsync(g).ConfigureAwait(false); added++; }
                catch { _pendingChanges.EnqueueAddGame(username, g); }
            }
            if (added > 0)
            {
                DevLogService.Log($"[Store Sync] Added {added} store game(s) to cloud games.json.");
                _ = _client.WriteSyncSignalAsync();
            }
        }
        catch { /* best-effort — cloud sync must not block the local merge */ }
    }

    private async Task SyncSteamOwnedGamesToCloudAsync(List<Services.SteamOwnedGame> steamGames)
    {
        if (steamGames.Count == 0) return;
        try
        {
            bool online = await _client.CheckHealthAsync().ConfigureAwait(false);
            if (!online) return;

            var cloudGames = await _client.GetGamesAsync().ConfigureAwait(false);
            var cloudPcTitles = new HashSet<string>(
                cloudGames
                    .Where(g => string.Equals(g.Platform, "PC", StringComparison.OrdinalIgnoreCase))
                    .Select(g => g.Title),
                StringComparer.OrdinalIgnoreCase);

            int added = 0;
            foreach (var sg in steamGames)
            {
                if (string.IsNullOrWhiteSpace(sg.Name)) continue;
                if (cloudPcTitles.Contains(sg.Name)) continue;

                try
                {
                    await _client.AddGameAsync(new Models.Game
                    {
                        Platform        = "PC",
                        Title           = sg.Name,
                        TitleId         = sg.AppId.ToString(),
                        CoverUrl        = sg.CoverUrl,
                        SteamAppId      = sg.AppId,
                        PlaytimeMinutes = Math.Max(0, sg.PlaytimeMinutes),
                    }).ConfigureAwait(false);
                    cloudPcTitles.Add(sg.Name);
                    added++;
                }
                catch { /* best-effort per title */ }
            }

            if (added > 0)
            {
                DevLogService.Log($"[Steam Sync] Added {added} Steam game(s) to cloud games.json.");
                _ = _client.WriteSyncSignalAsync();
            }
        }
        catch { /* best-effort — cloud sync must not block Steam import */ }
    }

    /// <summary>
    /// Fetches unlocked Steam achievements for the given list of games and syncs them
    /// to the Game OS cloud achievement store.  Only achievements not already present
    /// in <c>_achievements</c> are uploaded to avoid duplicate entries.
    /// </summary>
    private async Task SyncSteamAchievementsAsync(
        string apiKey, string steamUserId, List<Services.SteamOwnedGame> games)
    {
        if (string.IsNullOrWhiteSpace(apiKey) || string.IsNullOrWhiteSpace(steamUserId)) return;

        // Build a set of already-known unlocked keys so we skip duplicates
        var known = new HashSet<string>(
            _achievements
                .Where(a => !string.IsNullOrEmpty(a.UnlockedAt))
                .Select(a => $"pc|{a.GameTitle?.ToLowerInvariant()}|{a.AchievementId?.ToLowerInvariant()}"),
            StringComparer.Ordinal);

        int processed = 0;
        var newlyUnlockedAchievements = new List<Models.Achievement>();
        bool initialisedPerGameSync = false;

        foreach (var sg in games)
        {
            processed++;

            try
            {
                // Fetch ALL achievements (locked + unlocked) so the per-game cloud folder
                // contains the complete list, not just earned ones.
                // The Steam API returns human-readable names and descriptions when l=en.
                var allAch = await Services.SteamGameImportService
                    .FetchAllPlayerAchievementsAsync(apiKey, steamUserId, sg.AppId)
                    .ConfigureAwait(false);

                if (allAch.Count == 0) continue;

                // Find the titleId for this game in the library
                string? titleId = _library.FirstOrDefault(g =>
                    g.SteamAppId == sg.AppId ||
                    string.Equals(g.Title, sg.Name, StringComparison.OrdinalIgnoreCase))
                    ?.TitleId;

                // ── Per-game cloud folder (all achievements, locked + unlocked) ──────
                // Use the numeric Steam AppId as the folder key so the path matches the
                // expected format: Achievements/PC/{AppId}/achievements.json
                string titleKey = sg.AppId.ToString(System.Globalization.CultureInfo.InvariantCulture);

                // Detect first run for this game: check local per-game cache.
                // If the cache file doesn't exist the per-game cloud folder has not yet
                // been initialised on this device and must be written.
                string localPerGamePath = GetLocalPerGameAchievementsPath(
                    _profile?.Username ?? "", "PC", titleKey);
                bool localExists = File.Exists(localPerGamePath);

                int steamUnlocked = allAch.Count(a => a.Achieved == 1);
                // Count how many unlocked achievements we already know about for this game.
                int localUnlockedCount = localExists ? CountLocalUnlockedAchievements(localPerGamePath) : 0;
                bool hasNewUnlocks = steamUnlocked > localUnlockedCount;

                if (!localExists || hasNewUnlocks)
                {
                    if (!localExists)
                        initialisedPerGameSync = true;

                    // Build Achievement models for every achievement (locked + unlocked).
                    var fullList = allAch
                        .Select(a => new Models.Achievement
                        {
                            Platform      = "PC",
                            GameTitle     = sg.Name,
                            AchievementId = a.ApiName,
                            Name          = !string.IsNullOrWhiteSpace(a.Name) ? a.Name : a.ApiName,
                            Description   = a.Description,
                            // Empty string for locked, ISO 8601 date for unlocked.
                            UnlockedAt    = a.Achieved == 1
                                ? (a.UnlockTime > 0
                                    ? DateTimeOffset.FromUnixTimeSeconds(a.UnlockTime).UtcDateTime.ToString("O")
                                    : DateTime.UtcNow.ToString("O"))
                                : "",
                        })
                        .ToList();

                    // Write full list to the per-game cloud folder.
                    // Fire-and-forget to avoid blocking the sync loop.
                    // Even when 0 achievements are unlocked, we write the complete locked
                    // template so other devices can display the full achievement list
                    // (with all entries shown as locked) without needing the Steam API.
                    _ = Task.Run(async () =>
                    {
                        try
                        {
                            await _client.SaveFullGameAchievementsAsync(
                                "PC", titleKey, sg.Name, fullList)
                                .ConfigureAwait(false);
                            DevLogService.Log(
                                $"[SteamAchievements] Wrote {fullList.Count} achievements " +
                                $"({fullList.Count(x => !string.IsNullOrEmpty(x.UnlockedAt))} unlocked) " +
                                $"for '{sg.Name}' to cloud.");
                        }
                        catch (Exception ex)
                        {
                            DevLogService.Log(
                                $"[SteamAchievements] Cloud write failed for '{sg.Name}': {ex.Message}");
                        }
                    });

                    // Cache locally so subsequent runs can detect first-run quickly
                    // and compare unlock counts without a cloud round-trip.
                    WriteLocalPerGameAchievements(localPerGamePath, fullList);
                }

                // ── Global achievements.json (unlocked only, existing logic) ─────────
                foreach (var ach in allAch)
                {
                    if (ach.Achieved != 1) continue;

                    string key = $"pc|{sg.Name.ToLowerInvariant()}|{ach.ApiName.ToLowerInvariant()}";
                    if (known.Contains(key)) continue;

                    string unlockedAt = ach.UnlockTime > 0
                        ? DateTimeOffset.FromUnixTimeSeconds(ach.UnlockTime).UtcDateTime.ToString("O")
                        : DateTime.UtcNow.ToString("O");

                    var achievement = new Models.Achievement
                    {
                        Platform      = "PC",
                        GameTitle     = sg.Name,
                        AchievementId = ach.ApiName,
                        Name          = !string.IsNullOrWhiteSpace(ach.Name) ? ach.Name : ach.ApiName,
                        Description   = ach.Description,
                        UnlockedAt    = unlockedAt,
                    };
                    // Add to local in-memory list and track as new for cloud sync
                    _achievements.Add(achievement);
                    newlyUnlockedAchievements.Add(achievement);
                    known.Add(key);

                    // Log unlock event to the activity feed (non-fatal)
                    try
                    {
                        await _client.LogAchievementUnlockAsync(
                            "PC", sg.Name, titleId,
                            achievement.Name, null).ConfigureAwait(false);
                    }
                    catch { /* log failure must not stop the sync loop */ }
                }

                // Small delay between requests to avoid hitting Steam rate limits
                await Task.Delay(200).ConfigureAwait(false);
            }
            catch { /* best-effort per game */ }
        }

        // Persist all newly-unlocked achievements to the cloud user repo
        // (accounts/{username}/achievements.json) so they survive across sessions
        // and are visible on other devices / the web profile.
        if (newlyUnlockedAchievements.Count > 0)
        {
            try
            {
                await _client.SaveAchievementsAsync(newlyUnlockedAchievements).ConfigureAwait(false);
                DevLogService.Log($"[SteamAchievements] Saved {newlyUnlockedAchievements.Count} new unlocks to cloud.");
                _ = _client.WriteSyncSignalAsync();
            }
            catch { /* best-effort — sync must not block the UI */ }

            if (!string.IsNullOrEmpty(_profile?.Username))
                _offlineCache.Save(_profile.Username, _profile, _library, _achievements);
        }
        else if (initialisedPerGameSync)
        {
            _ = _client.WriteSyncSignalAsync();
        }

        // Update in-memory game achievement lists so the library cards show the right count
        Avalonia.Threading.Dispatcher.UIThread.Post(() =>
        {
            MergeAchievementsIntoLibrary(_library, _achievements);
            foreach (var game in _library)
            {
                var gameAchs = _achievements
                    .Where(a => string.Equals(a.Platform, "PC", StringComparison.OrdinalIgnoreCase) &&
                                string.Equals(a.GameTitle, game.Title, StringComparison.OrdinalIgnoreCase))
                    .ToList();
                if (gameAchs.Count > 0)
                    game.GameAchievements = gameAchs;
            }
        },
                Avalonia.Threading.DispatcherPriority.Background);
        _ = RefreshMyGamesAchievementLabelsAsync();

        DevLogService.Log($"[SteamAchievements] Synced achievements for {processed} Steam games.");
    }

    // ── Per-game local achievement cache helpers ───────────────────────────────

    /// <summary>
    /// Returns the path to the local per-game achievement cache file for a specific
    /// user / platform / game combination.
    /// The cache mirrors the structure of the private cloud repo:
    /// <c>%AppData%\GameOS\{username}\Achievements\{platform}\{titleKey}\achievements.json</c>
    /// The file is used to:
    /// <list type="bullet">
    ///   <item>Detect first-run (file absent → cloud folder not yet initialised on this device).</item>
    ///   <item>Count locally-known unlocks to skip cloud writes when nothing has changed.</item>
    ///   <item>Provide an offline fallback for the full per-game achievement list.</item>
    /// </list>
    /// </summary>
    private static string GetLocalPerGameAchievementsPath(string username, string platform, string titleKey)
    {
        string safeUser     = StorageHelpers.SanitiseName(username);
        string safePlatform = StorageHelpers.SanitiseName(platform);
        string safeTitleKey = StorageHelpers.SanitiseName(titleKey);
        return Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "GameOS", safeUser, "Achievements", safePlatform, safeTitleKey, "achievements.json");
    }

    /// <summary>
    /// Counts the number of achievements in the local per-game cache that have a
    /// non-empty <c>UnlockedAt</c> timestamp (i.e. that the player has earned).
    /// Returns 0 if the file cannot be read.
    /// </summary>
    private static int CountLocalUnlockedAchievements(string path)
    {
        try
        {
            string json = File.ReadAllText(path);
            var opts = new System.Text.Json.JsonSerializerOptions { PropertyNameCaseInsensitive = true };
            var list = System.Text.Json.JsonSerializer.Deserialize<List<Models.Achievement>>(json, opts);
            return list?.Count(a => a.IsUnlocked) ?? 0;
        }
        catch
        {
            return 0;
        }
    }

    /// <summary>
    /// Writes the full per-game achievement list to the local cache file.
    /// Creates any missing parent directories.  Failures are silently swallowed
    /// so a cache write error never blocks the sync loop.
    /// </summary>
    private static void WriteLocalPerGameAchievements(string path, List<Models.Achievement> achievements)
    {
        try
        {
            string? dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir))
                Directory.CreateDirectory(dir);
            string json = System.Text.Json.JsonSerializer.Serialize(
                achievements,
                new System.Text.Json.JsonSerializerOptions { WriteIndented = true });
            File.WriteAllText(path, json);
        }
        catch { /* best-effort */ }
    }

    /// <summary>
    /// Pulls the latest per-game achievement list (locked + unlocked) from the user's cloud
    /// and merges any newer unlocks into the open detail view and the local offline cache.
    /// Never downgrades an already-unlocked achievement; silently does nothing when offline.
    /// </summary>
    private async Task RefreshDetailAchievementsFromCloudAsync(Models.Game game)
    {
        try
        {
            string? user = _profile?.Username;
            if (string.IsNullOrEmpty(user)) return;
            string platform = Models.PlatformHelper.NormalizePlatform(game.Platform);

            List<Models.Achievement>? cloud = null;
            string? usedKey = null;
            foreach (var key in PerGameAchievementKeys(platform, game.SteamAppId, game.TitleId, game.Title))
            {
                var list = await _client.GetGameAchievementsAsync(platform, key).ConfigureAwait(false);
                if (list is { Count: > 0 }) { cloud = list; usedKey = key; break; }
            }
            if (cloud == null || usedKey == null) return;

            Avalonia.Threading.Dispatcher.UIThread.Post(() =>
            {
                game.GameAchievements = cloud;
                if (cloud.Count > game.TotalAchievements) game.TotalAchievements = cloud.Count;

                // Only touch the detail view if it still shows this game.
                if (!ShowDetail || !string.Equals(
                        Models.PlatformHelper.StripSpecialSymbols(DetailVm.Title),
                        Models.PlatformHelper.StripSpecialSymbols(game.Title),
                        StringComparison.OrdinalIgnoreCase))
                    return;

                var merged = DetailVm.Achievements.ToList();
                bool changed = false;
                foreach (var c in cloud.Where(c => c.IsUnlocked))
                {
                    var match = merged.FirstOrDefault(a => SameAchievement(a, c));
                    if (match == null)
                    {
                        merged.Add(CloneAchievement(c));
                        changed = true;
                    }
                    else if (!match.IsUnlocked)
                    {
                        match.UnlockedAt = c.UnlockedAt;
                        changed = true;
                    }
                }
                if (merged.Count == 0)
                {
                    merged = cloud.Select(CloneAchievement).ToList();
                    changed = true;
                }
                if (changed) DetailVm.PopulateAchievements(merged);
            },
                Avalonia.Threading.DispatcherPriority.Background);

            // Refresh the offline cache so offline sessions show the latest state.
            string localPath = GetLocalPerGameAchievementsPath(user, platform, usedKey);
            if (!File.Exists(localPath) || CountLocalUnlockedAchievements(localPath) < cloud.Count(a => a.IsUnlocked))
                WriteLocalPerGameAchievements(localPath, cloud);
        }
        catch { /* best-effort — offline falls back to cached data */ }
    }

    /// <summary>
    /// When a Steam PC game is opened and has no achievement data in the Games.Database,
    /// fetches the full achievement schema from the Steam API, uploads it to the public
    /// Games.Database so all users benefit, then syncs the player's unlocked achievements
    /// to their Game OS profile and displays them in the currently-open detail view.
    /// </summary>
    private async Task TryContributeSteamGameAchievementsAsync(int appId, string gameName)
    {
        if (appId <= 0) return;
        try
        {
            var settings = Services.AppSettingsService.Load();
            if (string.IsNullOrWhiteSpace(settings.SteamApiKey)) return;

            // 1. Fetch ALL achievements (template) from Steam — this includes both locked
            //    and unlocked achievements, giving us the canonical achievement list.
            var schema = await Services.SteamGameImportService
                .FetchSchemaForGameAsync(settings.SteamApiKey, appId)
                .ConfigureAwait(false);
            if (schema.Count == 0) return;

            // 2. Upload the schema to the public Games.Database so future users of this
            //    game will automatically get achievements without needing a Steam API call.
            string? achUrl = null;
            try
            {
                var ghSvc = new Services.GitHubDataService();
                achUrl = await ghSvc.UploadSteamAchievementsToDatabaseAsync(appId, gameName, schema)
                                    .ConfigureAwait(false);
            }
            catch { /* best-effort — proceed to display even if upload fails */ }

            // 3. Build the Achievement list from the schema so the detail view can show them
            var achievements = schema
                .Select(a => new Models.Achievement
                {
                    Platform      = "PC",
                    GameTitle     = gameName,
                    AchievementId = a.ApiName,
                    Name          = string.IsNullOrWhiteSpace(a.DisplayName) ? a.ApiName : a.DisplayName,
                    Description   = a.Description,
                    IconUrl       = string.IsNullOrEmpty(a.Icon) ? null : a.Icon,
                })
                .ToList();

            // 3a. Cache the schema locally so the detail view works offline and loads
            //     instantly on subsequent opens (mirrors FetchAndDisplayAchievementsAsync).
            if (!string.IsNullOrEmpty(achUrl))
            {
                try
                {
                    string? writePath = _metadataCache.GetAchievementsCachePath("PC", null, gameName);
                    if (!string.IsNullOrEmpty(writePath) && !File.Exists(writePath))
                    {
                        var dbAchs = schema.Select(a => new
                        {
                            achievementId = a.ApiName,
                            name          = string.IsNullOrWhiteSpace(a.DisplayName) ? a.ApiName : a.DisplayName,
                            description   = a.Description,
                            iconUrl       = string.IsNullOrEmpty(a.Icon) ? (string?)null : a.Icon,
                        });
                        var json = System.Text.Json.JsonSerializer.Serialize(dbAchs,
                            new System.Text.Json.JsonSerializerOptions { WriteIndented = true });
                        var dir = Path.GetDirectoryName(writePath);
                        if (!string.IsNullOrEmpty(dir))
                            Directory.CreateDirectory(dir);
                        await File.WriteAllTextAsync(writePath, json).ConfigureAwait(false);
                        DevLogService.Log($"[SteamAch] Cached achievements for '{gameName}' at {writePath}");
                    }
                }
                catch { /* best-effort — cache write must not block the detail view */ }
            }

            // Update the library entry and detail view on the UI thread
            Avalonia.Threading.Dispatcher.UIThread.Post(() =>
            {
                // Stamp the achievements URL onto the in-memory library entry
                if (!string.IsNullOrEmpty(achUrl))
                {
                    var libEntry = _library.FirstOrDefault(g =>
                        g.SteamAppId == appId ||
                        string.Equals(g.Title, gameName, StringComparison.OrdinalIgnoreCase));
                    if (libEntry != null && string.IsNullOrEmpty(libEntry.AchievementsUrl))
                        libEntry.AchievementsUrl = achUrl;
                }

                // Display in the currently-open detail panel if it's still showing this game
                if (string.Equals(DetailVm.Title, gameName, StringComparison.OrdinalIgnoreCase) &&
                    !DetailVm.HasAchievements)
                {
                    DetailVm.PopulateAchievements(achievements);
                }
            },
                Avalonia.Threading.DispatcherPriority.Background);

            // 4. Sync the player's own unlocked achievements from Steam to their profile
            if (!string.IsNullOrWhiteSpace(settings.SteamUserId))
            {
                var steamGame = new Services.SteamOwnedGame { AppId = appId, Name = gameName };
                await SyncSteamAchievementsAsync(
                    settings.SteamApiKey, settings.SteamUserId,
                    new List<Services.SteamOwnedGame> { steamGame })
                    .ConfigureAwait(false);

                // Re-stamp unlocked status on the displayed achievements
                Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                {
                    if (!string.Equals(DetailVm.Title, gameName, StringComparison.OrdinalIgnoreCase))
                        return;

                    var unlockedKeys = new HashSet<string>(
                        _achievements
                            .Where(a => string.Equals(a.GameTitle, gameName, StringComparison.OrdinalIgnoreCase) &&
                                        !string.IsNullOrEmpty(a.UnlockedAt))
                            .Select(a => a.AchievementId ?? a.Name),
                        StringComparer.OrdinalIgnoreCase);

                    if (unlockedKeys.Count == 0) return;

                    // Rebuild achievement list with unlock dates merged in
                    var merged = DetailVm.Achievements
                        .Select(a =>
                        {
                            var cloud = _achievements.FirstOrDefault(ca =>
                                string.Equals(ca.GameTitle, gameName, StringComparison.OrdinalIgnoreCase) &&
                                (string.Equals(ca.AchievementId, a.AchievementId, StringComparison.OrdinalIgnoreCase) ||
                                 string.Equals(ca.Name, a.Name, StringComparison.OrdinalIgnoreCase)));
                            if (cloud != null && !string.IsNullOrEmpty(cloud.UnlockedAt))
                                a.UnlockedAt = cloud.UnlockedAt;
                            return a;
                        })
                        .ToList();

                    DetailVm.PopulateAchievements(merged);
                },
                Avalonia.Threading.DispatcherPriority.Background);
            }
        }
        catch (Exception ex) { DevLogService.Log($"[SteamAch] TryContributeSteamGameAchievementsAsync failed for appId={appId}: {ex.Message}"); }
    }

    /// <summary>
    /// Best-effort task: seeds Switch game achievement JSON files to the public
    /// Games.Database for any game that has a local definition in
    /// <c>Switch Ach/Games/</c> but whose Games.Database entry does not yet have an
    /// <c>Achievement.json</c> file.
    ///
    /// <para>Called after every successful online login.  On the first run on a machine
    /// with a valid GitHub token it uploads the bundled JSON; on subsequent runs it
    /// detects the file already exists and exits immediately.</para>
    /// </summary>
    private async Task TrySeedSwitchGameAchievementsAsync()
    {
        // Map: (titleId, localJsonFileName)
        // Add new entries here whenever a new Switch game achievement file is created
        // in the Switch Ach/Games/ folder.
        var seedList = new[]
        {
            ("010028600EBDA000", "Super Mario 3D World & Bowser's Fury.json"),
            ("0100000000010000", "Super Mario Odyssey.json"),
        };

        string switchAchDir = System.IO.Path.Combine(AppContext.BaseDirectory, "Switch Ach", "Games");

        try
        {
            using var svc = new Services.GitHubDataService();

            foreach (var (titleId, filename) in seedList)
            {
                try
                {
                    string localPath = System.IO.Path.Combine(switchAchDir, filename);
                    if (!System.IO.File.Exists(localPath)) continue;

                    // Games.Database path: Data/Nintendo - Switch/Games/{titleId}/Achievement.json
                    string dbFilePath = $"Data/Nintendo - Switch/Games/{titleId}/Achievement.json";

                    // Only upload when the file is absent — do not overwrite intentional edits.
                    var (existing, _) = await svc.ReadGamesDatabaseFileAsync<object>(dbFilePath)
                        .ConfigureAwait(false);
                    if (existing != null) continue;

                    string localJson = await System.IO.File.ReadAllTextAsync(localPath)
                        .ConfigureAwait(false);

                    // Deserialize via JsonDocument so the object graph roundtrips correctly
                    // without losing fields (avoids the Dictionary<string,object> flattening).
                    using var doc = System.Text.Json.JsonDocument.Parse(localJson);
                    var contentElement = doc.RootElement.Clone();

                    await svc.WriteGamesDatabaseFileAsync(
                        dbFilePath,
                        contentElement,
                        $"Seed Switch achievements for {titleId}").ConfigureAwait(false);

                    DevLogService.Log($"[SwitchSeed] Uploaded Achievement.json for {titleId} to Games.Database.");
                }
                catch (Exception ex)
                {
                    DevLogService.Log($"[SwitchSeed] Skipped {titleId}: {ex.Message}");
                }
            }
        }
        catch (Exception ex)
        {
            DevLogService.Log($"[SwitchSeed] TrySeedSwitchGameAchievementsAsync failed: {ex.Message}");
        }
    }
    /// <para>
    /// This is the cross-device sync path for achievements: when Device A (with a Steam API key)
    /// has written the per-game achievement folder to the private cloud repo, Device B (without
    /// a Steam API key) can restore the complete achievement list — including locked entries —
    /// from the cloud without any Steam credentials.
    /// </para>
    /// Failures are silently swallowed; the task is entirely best-effort.
    /// </summary>
    private async Task BackgroundSyncPerGameAchievementsFromCloudAsync()
    {
        if (_profile == null) return;

        // Process at most this many games per session to balance the initial sync speed
        // against GitHub API rate limits (5,000 authenticated requests/hour).
        const int MaxBackgroundSyncGames = 50;

        // Focus on Steam games that don't yet have a local per-game cache.
        // Process most-played games first so the detail views users are likely to
        // open next are populated before the later games in the queue.
        var steamGames = _library
            .Where(g => g.SteamAppId.HasValue && g.SteamAppId.Value > 0)
            .OrderByDescending(g => g.PlaytimeMinutes)
            .Take(MaxBackgroundSyncGames)
            .ToList();

        if (steamGames.Count == 0) return;

        DevLogService.Log(
            $"[AchievementSync] Background cloud sync: checking {steamGames.Count} Steam games…");

        int loaded = 0;

        foreach (var game in steamGames)
        {
            try
            {
                string titleKey = game.SteamAppId!.Value.ToString(
                    System.Globalization.CultureInfo.InvariantCulture);
                string localPath = GetLocalPerGameAchievementsPath(
                    _profile.Username, "PC", titleKey);

                // Skip games that already have a local per-game cache.
                // SyncSteamAchievementsAsync keeps those up-to-date via the Steam API.
                if (File.Exists(localPath)) continue;

                // Try to download the per-game achievement file from the cloud.
                var cloudAchs = await _client.GetGameAchievementsAsync("PC", titleKey)
                    .ConfigureAwait(false);

                if (cloudAchs == null || cloudAchs.Count == 0) continue;

                // Write to local cache so the file exists on the next session and this
                // code skips the cloud round-trip.
                WriteLocalPerGameAchievements(localPath, cloudAchs);
                loaded++;

                // Update the in-memory game record so the detail view shows the full list
                // (locked + unlocked) without needing another network fetch.
                Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                {
                    game.GameAchievements = cloudAchs;
                    if (cloudAchs.Count > game.TotalAchievements)
                        game.TotalAchievements = cloudAchs.Count;
                },
                Avalonia.Threading.DispatcherPriority.Background);
                SetCachedAchievementTotal("PC", titleKey, game.Title, cloudAchs.Count);

                DevLogService.Log(
                    $"[AchievementSync] Loaded {cloudAchs.Count} achievements " +
                    $"({cloudAchs.Count(a => !string.IsNullOrEmpty(a.UnlockedAt))} unlocked) " +
                    $"from cloud for '{game.Title}'.");

                // Brief pause between cloud reads to avoid rate-limiting the GitHub API.
                await Task.Delay(150).ConfigureAwait(false);
            }
            catch { /* best-effort per game */ }
        }

        if (loaded > 0)
        {
            DevLogService.Log(
                $"[AchievementSync] Synced per-game achievements from cloud for {loaded} game(s).");
            // Refresh the library view so card denominators reflect the full counts.
            Avalonia.Threading.Dispatcher.UIThread.Post(() => LibraryVm.Load(_library),
                Avalonia.Threading.DispatcherPriority.Background);
            _ = RefreshMyGamesAchievementLabelsAsync();
        }
    }

    private void UpdateCacheSyncLabel(string label, bool force = false)
    {
        bool shouldPost;
        lock (_cacheLabelGate)
        {
            long now = Environment.TickCount64;
            long elapsed = now - _lastCacheLabelUpdatedAt;

            shouldPost = force ||
                         !string.Equals(_lastCacheLabelText, label, StringComparison.Ordinal) ||
                         elapsed >= 500;
            if (!shouldPost) return;

            _lastCacheLabelText = label;
            _lastCacheLabelUpdatedAt = now;
        }

        Avalonia.Threading.Dispatcher.UIThread.Post(() => CacheSyncLabel = label,
                Avalonia.Threading.DispatcherPriority.Background);
    }

    private void ResetCacheSyncLabelTracking()
    {
        lock (_cacheLabelGate)
        {
            _lastCacheLabelText = "";
            _lastCacheLabelUpdatedAt = 0;
        }
    }

    /// <summary>
    /// Background task: iterates all cloud library games and caches metadata + images
    /// not yet populated on the in-memory object (e.g. because enrichment is still
    /// running in parallel), the task fetches the missing data directly from the
    /// Games.Database so all library games — including Switch ROMs — are fully cached.
    /// Also saves a <c>game.json</c> file with rich game metadata.
    /// Reports progress via IsCachingGames / CacheSyncLabel.
    /// </summary>
    private async Task BackgroundCacheLibraryAsync(List<Game> library)
    {
        Interlocked.Exchange(ref _libraryCacheQueued, 1);
        if (!await _libraryCacheSemaphore.WaitAsync(0).ConfigureAwait(false))
            return;

        try
        {
            while (Interlocked.Exchange(ref _libraryCacheQueued, 0) == 1)
            {
                await BackgroundCacheLibraryCoreAsync(_library.ToList()).ConfigureAwait(false);
            }
        }
        finally
        {
            _libraryCacheSemaphore.Release();
        }
    }

    private async Task BackgroundCacheLibraryCoreAsync(List<Game> library)
    {
        if (library.Count == 0) return;
        System.Threading.Interlocked.Increment(ref _cacheTaskCount);
        Avalonia.Threading.Dispatcher.UIThread.Post(() => IsCachingGames = true,
                Avalonia.Threading.DispatcherPriority.Background);
        try
        {
            // Group by platform so we fetch each Games.Database at most once
            var byPlatform = library
                .GroupBy(g => g.Platform, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(grp => grp.Key, grp => grp.ToList(), StringComparer.OrdinalIgnoreCase);

            foreach (var (platform, games) in byPlatform)
            {
                // Fetch the platform database once — used to fill in missing CoverUrl /
                // AchievementsUrl and to produce the game.json metadata file.
                List<DatabaseGame>? dbGames = null;
                bool anyNeedDb = games.Any(g =>
                    string.IsNullOrEmpty(g.CoverUrl) ||
                    string.IsNullOrEmpty(g.AchievementsUrl) ||
                    !_metadataCache.IsGameInfoCached(g.Platform, g.TitleId, g.Title));
                if (anyNeedDb && OnlineMetadataAllowed(platform))
                {
                    try { dbGames = await GameOsClient.FetchGamesDatabaseAsync(platform).ConfigureAwait(false); }
                    catch { /* best-effort — fall through to cache whatever we already have */ }
                }

                foreach (var game in games)
                {
                    try
                    {
                        // Resolve effective CoverUrl and AchievementsUrl, falling back to
                        // the Games.Database when the in-memory game object is incomplete.
                        string? coverUrl       = game.CoverUrl;
                        string? achievementsUrl = game.AchievementsUrl;
                        DatabaseGame? dbGame   = null;

                        if (dbGames != null &&
                            (string.IsNullOrEmpty(coverUrl) ||
                             string.IsNullOrEmpty(achievementsUrl) ||
                             !_metadataCache.IsGameInfoCached(game.Platform, game.TitleId, game.Title)))
                        {
                            dbGame = FindDatabaseGame(dbGames, game.Title, game.TitleId);
                            if (dbGame != null)
                            {
                                if (string.IsNullOrEmpty(coverUrl))
                                    coverUrl = dbGame.CoverUrl;
                                if (string.IsNullOrEmpty(achievementsUrl))
                                    achievementsUrl = dbGame.AchievementsUrl;
                            }
                        }

                        UpdateCacheSyncLabel($"Caching {game.Title}…");

                        // Create a minimal game record with the best-available CoverUrl and
                        // AchievementsUrl for caching — avoids racing with
                        // EnrichLibraryFromDatabaseAsync which may be updating the same game
                        // objects concurrently on another thread.
                        bool fullyCached =
                            _metadataCache.GetCachedCoverPath(game.Platform, game.TitleId, game.Title) != null &&
                            _metadataCache.GetCachedAchievementsPath(game.Platform, game.TitleId, game.Title) != null &&
                            _metadataCache.IsGameInfoCached(game.Platform, game.TitleId, game.Title);
                        if (fullyCached)
                            continue;

                        var gameForCache = new Models.Game
                        {
                            Platform        = game.Platform,
                            Title           = game.Title,
                            TitleId         = game.TitleId,
                            CoverUrl        = coverUrl,
                            AchievementsUrl = achievementsUrl,
                        };
                        await _metadataCache.CacheGameAsync(gameForCache).ConfigureAwait(false);

                        // Save game.json with full metadata so the launcher can display
                        // rich info (name, id, cover urls, description, etc.) offline.
                        if (dbGame != null && !_metadataCache.IsGameInfoCached(game.Platform, game.TitleId, game.Title))
                        {
                            await _metadataCache.CacheGameInfoJsonAsync(
                                game.Platform, game.TitleId ?? dbGame.TitleId, game.Title,
                                dbGame).ConfigureAwait(false);
                        }
                    }
                    catch { /* best-effort */ }
                }
            }

            // Prune stale cache entries while retaining anything still present in
            // either cloud library or local scan results.
            try
            {
                var currentEntries = new List<(string Platform, string Key)>();
                foreach (var game in library)
                {
                    var key = ResolveCacheKey(game.TitleId, game.Title);
                    if (!string.IsNullOrEmpty(key))
                        currentEntries.Add((game.Platform, key));
                }

                await Avalonia.Threading.Dispatcher.UIThread.InvokeAsync(() =>
                {
                    foreach (var localGame in LibraryVm.LocalGames)
                    {
                        var key = ResolveCacheKey(null, localGame.Title);
                        if (!string.IsNullOrEmpty(key))
                            currentEntries.Add(("PC", key));
                    }

                    foreach (var localRom in LibraryVm.LocalRoms)
                    {
                        var key = ResolveCacheKey(localRom.TitleId, localRom.Title);
                        if (!string.IsNullOrEmpty(key))
                            currentEntries.Add((localRom.Platform, key));
                    }
                });

                _metadataCache.PruneMissingGames(currentEntries);
            }
            catch { /* best-effort */ }
        }
        finally
        {
            if (System.Threading.Interlocked.Decrement(ref _cacheTaskCount) == 0)
            {
                Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                {
                    IsCachingGames = false;
                    CacheSyncLabel = "";
                },
                Avalonia.Threading.DispatcherPriority.Background);
                ResetCacheSyncLabelTracking();
            }
        }
    }

    /// <summary>
    /// Background task: iterates all locally-detected games (PC games and ROMs found by the
    /// scanner) and downloads metadata + achievements.json for each one from the Games.Database
    /// — mirroring what the website shows.  Safe to call multiple times; already-cached assets
    /// are skipped.
    /// </summary>
    private async Task BackgroundCacheLocalGamesAsync()
    {
        Interlocked.Exchange(ref _localCacheQueued, 1);
        if (!await _localCacheSemaphore.WaitAsync(0).ConfigureAwait(false))
            return;

        try
        {
            while (Interlocked.Exchange(ref _localCacheQueued, 0) == 1)
                await BackgroundCacheLocalGamesCoreAsync().ConfigureAwait(false);
        }
        finally
        {
            _localCacheSemaphore.Release();
        }
    }

    private async Task BackgroundCacheLocalGamesCoreAsync()
    {
        try
        {
            // Snapshot local games on the UI thread to avoid collection-modified exceptions
            List<(string Title, string Platform, string? TitleId)> sources = new();
            await Avalonia.Threading.Dispatcher.UIThread.InvokeAsync(() =>
            {
                foreach (var g in LibraryVm.LocalGames)
                    sources.Add((g.Title, "PC", null));
                foreach (var r in LibraryVm.LocalRoms)
                    sources.Add((r.Title, r.Platform, r.TitleId));
            });

            if (sources.Count == 0) return;

            DevLogService.Log($"[Cache] BackgroundCacheLocalGamesAsync: {sources.Count} local games to process.");

            System.Threading.Interlocked.Increment(ref _cacheTaskCount);
            Avalonia.Threading.Dispatcher.UIThread.Post(() =>
            {
                IsCachingGames = true;
            },
                Avalonia.Threading.DispatcherPriority.Background);
            UpdateCacheSyncLabel("Scanning local games…", force: true);

            // Group by platform to fetch each database at most once
            var byPlatform = sources
                .GroupBy(s => s.Platform, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(g => g.Key, g => g.ToList(), StringComparer.OrdinalIgnoreCase);

            try
            {
                foreach (var (platform, entries) in byPlatform)
                {
                    try
                    {
                        var pendingEntries = entries
                            .Where(entry =>
                                _metadataCache.GetCachedCoverPath(platform, entry.TitleId, entry.Title) == null ||
                                _metadataCache.GetCachedAchievementsPath(platform, entry.TitleId, entry.Title) == null ||
                                !_metadataCache.IsGameInfoCached(platform, entry.TitleId, entry.Title))
                            .ToList();
                        if (pendingEntries.Count == 0)
                            continue;

                        if (!OnlineMetadataAllowed(platform)) continue;
                        var dbGames = await GameOsClient.FetchGamesDatabaseAsync(platform).ConfigureAwait(false);
                        if (dbGames.Count == 0) continue;

                        foreach (var (title, _, titleId) in pendingEntries)
                        {
                            try
                            {
                                var dbGame = FindDatabaseGame(dbGames, title, titleId);
                                if (dbGame == null) continue;

                                // Resolve the effective cache key: scanner titleId → database titleId → title
                                string? cacheKey = titleId ?? dbGame.TitleId;

                                UpdateCacheSyncLabel($"Caching {dbGame.Title ?? title}…");

                                await _metadataCache.CacheLocalGameAsync(
                                    platform,
                                    cacheKey,
                                    title,
                                    dbGame.CoverUrl,
                                    dbGame.AchievementsUrl).ConfigureAwait(false);

                                // Save game.json with full metadata (name, id, cover urls, etc.)
                                await _metadataCache.CacheGameInfoJsonAsync(
                                    platform,
                                    cacheKey,
                                    title,
                                    dbGame).ConfigureAwait(false);
                            }
                            catch { /* best-effort per game */ }
                        }
                    }
                    catch { /* best-effort per platform */ }
                }
            }
            finally
            {
                if (System.Threading.Interlocked.Decrement(ref _cacheTaskCount) == 0)
                {
                    Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                    {
                        IsCachingGames = false;
                        CacheSyncLabel = "";
                    },
                Avalonia.Threading.DispatcherPriority.Background);
                    ResetCacheSyncLabelTracking();
                }
            }
        }
        catch (Exception ex)
        {
            DevLogService.Log($"[Cache] BackgroundCacheLocalGamesAsync failed: {ex.Message}");
        }
    }

    private static string ResolveCacheKey(string? titleId, string? title)
    {
        if (!string.IsNullOrWhiteSpace(titleId))
            return titleId;
        return title ?? "";
    }
    /// <summary>Formats the last-synced label for the Settings Sync section.</summary>
    private static string FormatLastSyncedLabel(DateTime lastSyncedAt)
    {
        if (lastSyncedAt == DateTime.MinValue) return "Last synced: never";
        var elapsed = DateTime.UtcNow - lastSyncedAt;
        if (elapsed.TotalSeconds < 60)  return "Last synced: just now";
        if (elapsed.TotalMinutes < 2)   return "Last synced: 1 minute ago";
        if (elapsed.TotalMinutes < 60)  return $"Last synced: {(int)elapsed.TotalMinutes} minutes ago";
        if (elapsed.TotalHours < 2)     return "Last synced: 1 hour ago";
        return $"Last synced: {(int)elapsed.TotalHours} hours ago";
    }

    // ── Message polling & OS notifications ────────────────────────────────────

    /// <summary>Maximum number of friends to poll per cycle to avoid excessive API calls.</summary>
    private const int MaxFriendsToPoll = 20;

    /// <summary>
    /// Starts a background timer that polls for new direct messages every 60 seconds.
    /// Fires an OS notification whenever a new message arrives from a friend.
    /// </summary>
    private void StartMessagePolling()
    {
        _messagePoller?.Dispose();
        _lastKnownMessageAt.Clear();
        _notifSeeded = false;
        int tick = 0;
        _messagePoller = new Timer(_ =>
        {
            // Fire-and-forget with structured exception handling
            Task.Run(async () =>
            {
                try   { await PollInviteNotificationsAsync().ConfigureAwait(false); }
                catch { /* polling failure is non-fatal */ }
                int n = Interlocked.Increment(ref tick);
                if (n % 15 == 0) await RefreshFriendsAsync().ConfigureAwait(false);
                if (n % 3 != 0) return;
                try   { await PollMessagesAsync().ConfigureAwait(false); }
                catch { /* polling failure is non-fatal */ }
            });
        }, null, TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(20));
    }

    // ── Invite / watch party / mod share notifications (Quick Guide) ──────────
    private bool _notifSeeded;
    private readonly Dictionary<string, DateTime> _freshNotifs = new();
    private static readonly TimeSpan FreshNotifWindow = TimeSpan.FromMinutes(3);

    private async Task PollInviteNotificationsAsync()
    {
        if (!_client.IsAuthenticated) return;
        var (invites, shares) = await InboxVm.PollPendingAsync();
        if (!InboxVm.LastPollCompleted) return;
        bool seed = !_notifSeeded;
        _notifSeeded = true;
        if (seed) return;
        foreach (var inv in invites)
        {
            lock (_freshNotifs) _freshNotifs[InviteNotifId(inv)] = DateTime.UtcNow;
            NotificationService.ShowMessageNotification(inv.From, InviteNotifDetail(inv) + " — open the Quick Guide to accept");
        }
        foreach (var sh in shares)
        {
            lock (_freshNotifs) _freshNotifs["share:" + sh.Id] = DateTime.UtcNow;
            NotificationService.ShowMessageNotification(sh.From, "Shared a mod: " + sh.Payload.Name + " — open the Quick Guide to accept");
        }
        if (invites.Count + shares.Count > 0)
            Avalonia.Threading.Dispatcher.UIThread.Post(() =>
            {
                if (ShowQuickMenu) QuickMenuVm.SetNotifications(BuildQuickNotifications());
            });
    }

    private static string InviteNotifId(GameInvite i) => "invite:" + i.InviteId;

    private static string InviteNotifDetail(GameInvite i) =>
        i.StreamPort.HasValue || string.Equals(i.Kind, "watch", StringComparison.OrdinalIgnoreCase)
            ? (i.Control ? $"Play together: {i.GameName} (use your controller)" : $"Watch party: {i.GameName}")
            : $"Invited you to play {i.GameName}";

    private List<QuickNotificationVm> BuildQuickNotifications()
    {
        var list = new List<QuickNotificationVm>();
        foreach (var i in InboxVm.PendingInvites.ToList())
        {
            bool watch = i.StreamPort.HasValue || string.Equals(i.Kind, "watch", StringComparison.OrdinalIgnoreCase);
            list.Add(new QuickNotificationVm
            {
                Id = InviteNotifId(i), Glyph = watch && !i.Control ? "📺" : "🎮", Source = i,
                Title = i.Control ? $"{i.From} invited you to play together" : watch ? $"{i.From} started a watch party" : $"{i.From} invited you",
                Detail = InviteNotifDetail(i),
            });
        }
        foreach (var sh in InboxVm.PendingModShares.ToList())
            list.Add(new QuickNotificationVm
            {
                Id = "share:" + sh.Id, Glyph = "🧩", Source = sh, Title = sh.Title, Detail = sh.Detail,
            });
        lock (_freshNotifs)
        {
            foreach (var n in list)
                n.IsFresh = _freshNotifs.TryGetValue(n.Id, out var at) && DateTime.UtcNow - at < FreshNotifWindow;
        }
        return list;
    }

    private async Task AcceptQuickNotificationAsync(QuickNotificationVm n)
    {
        lock (_freshNotifs) _freshNotifs.Remove(n.Id);
        if (n.Source is GameInvite inv) await InboxVm.AcceptInviteCommand.ExecuteAsync(inv);
        else if (n.Source is PendingModShare sh) InboxVm.AcceptModShareCommand.Execute(sh);
    }

    private async Task DeclineQuickNotificationAsync(QuickNotificationVm n)
    {
        lock (_freshNotifs) _freshNotifs.Remove(n.Id);
        if (n.Source is GameInvite inv) await InboxVm.DeclineInviteCommand.ExecuteAsync(inv);
        else if (n.Source is PendingModShare sh) InboxVm.DeclineModShareCommand.Execute(sh);
    }

    /// <summary>Opening the Quick Guide while an invite just arrived accepts the newest one.</summary>
    private void AutoAcceptFreshNotification()
    {
        var fresh = QuickMenuVm.Notifications.LastOrDefault(n => n.IsFresh);
        if (fresh == null) return;
        _ = QuickMenuVm.AcceptNotificationCommand.ExecuteAsync(fresh);
    }

    /// <summary>
    /// Fetches recent messages from online friends and fires a notification for any
    /// messages that arrived since the last poll.  Suppresses notifications for the
    /// conversation that is currently open in the Friends view.
    /// </summary>
    private async Task PollMessagesAsync()
    {
        if (!_client.IsAuthenticated) return;

        try
        {
            // Collect online friend usernames to poll (limit to avoid excessive API calls)
            var friends = FriendsVm.OnlineFriends
                .Concat(FriendsVm.OfflineFriends)
                .Select(f => f.Username)
                .Take(MaxFriendsToPoll)
                .ToList();

            foreach (var friendUsername in friends)
            {
                try
                {
                    var messages = (await _client.GetMessagesAsync(friendUsername))
                        .Where(m => !ModShareService.IsShareMessage(m.Text) && !InviteMessageService.IsInviteMessage(m.Text))
                        .ToList();
                    if (messages.Count == 0) continue;

                    // The most recent message in the conversation
                    var latest = messages
                        .OrderByDescending(m => m.SentAt)
                        .FirstOrDefault();

                    if (latest == null) continue;

                    // Only surface messages sent by the friend (not the logged-in user)
                    if (!string.Equals(latest.From, friendUsername, StringComparison.OrdinalIgnoreCase))
                        continue;

                    _lastKnownMessageAt.TryGetValue(friendUsername, out var lastSeen);

                    bool isNew = string.IsNullOrEmpty(lastSeen) ||
                                 string.Compare(latest.SentAt, lastSeen, StringComparison.Ordinal) > 0;

                    if (isNew)
                    {
                        _lastKnownMessageAt[friendUsername] = latest.SentAt;

                        // Skip notification if this conversation is currently open
                        bool conversationOpen =
                            string.Equals(FriendsVm.ConversationFriend, friendUsername,
                                          StringComparison.OrdinalIgnoreCase) &&
                            FriendsVm.ShowConversation;
                        if (!conversationOpen)
                        {
                            conversationOpen =
                                string.Equals(InboxVm.ConversationFriend, friendUsername,
                                              StringComparison.OrdinalIgnoreCase) &&
                                InboxVm.ShowConversation;
                        }

                        // Skip notification if this is the very first poll (seed phase)
                        bool seedPhase = string.IsNullOrEmpty(lastSeen);

                        if (!conversationOpen && !seedPhase)
                        {
                            string preview = latest.Text.Length > 80
                                ? latest.Text[..80] + "…"
                                : latest.Text;
                            NotificationService.ShowMessageNotification(friendUsername, preview);
                        }
                    }
                }
                catch { /* best-effort per friend */ }
            }
        }
        catch { /* best-effort — polling failure is non-fatal */ }
    }
}
