using System;
using System.Collections.ObjectModel;
using System.Linq;
using System.Windows.Input;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace GameLauncher.ViewModels;

/// <summary>One row of the controller-navigable action list shown by the Hub / Wii / Switch / Steam quick menus.</summary>
public partial class QuickMenuHubActionVm : ObservableObject
{
    public string Title { get; init; } = "";
    public string Subtitle { get; init; } = "";
    public string Glyph { get; init; } = "";
    /// <summary>Stable id used by Settings → Quick Menu customisation to hide the action.</summary>
    public string Key { get; init; } = "";
    /// <summary>Null for read-only rows (e.g. achievements); the cursor skips them.</summary>
    public Action? Run { get; init; }
    public bool IsActionable => Run != null;
    public ICommand ActivateCommand => new RelayCommand(() => Run?.Invoke());
    public bool HasSubtitle => !string.IsNullOrEmpty(Subtitle);
    [ObservableProperty] private bool _isCursor;
}

public partial class QuickMenuViewModel
{
    public ObservableCollection<QuickMenuHubActionVm> HubActions { get; } = new();
    [ObservableProperty] private int _hubActionIndex = -1;

    public bool UsesSwitchGuideLayout => IsSwitchTheme;
    public bool UsesSteamGuideLayout => IsSteamBpmTheme;
    public bool UsesXbOneGuideLayout => IsXbOneTheme;
    public bool UsesPs6GuideLayout => IsPs6Theme;
    public bool HasHubActions => HubActions.Count > 0;

    private bool _rebuildingHubActions;

    /// <summary>PS6 guide: false = focus on the dock (L1/R1 switch tabs), true = focus inside the tab's menu.</summary>
    [ObservableProperty] private bool _ps6ListFocused;
    partial void OnPs6ListFocusedChanged(bool value) => SyncHubCursor();
    partial void OnXb360ToolsSubModeChanged(bool value) => SyncHubCursor();

    /// <summary>Rebuilds the action list for the active page (or the fixed Wii bubble row).</summary>
    public void RebuildHubActions()
    {
        if (_rebuildingHubActions) return;
        _rebuildingHubActions = true;
        try
        {
            HubActions.Clear();
            var hidden = Services.AppSettingsService.Load().QuickMenuHiddenActions ?? new();
            foreach (var a in BuildHubActions())
                if (a.Key.Length == 0 || !hidden.Contains(a.Key, StringComparer.OrdinalIgnoreCase)) HubActions.Add(a);
            HasActiveMedia = MediaStatusProvider?.Invoke() != null;
            RefreshMediaVolume();
            HubActionIndex = Array.FindIndex(HubActions.ToArray(), a => a.IsActionable);
            SyncHubCursor();
            OnPropertyChanged(nameof(HasHubActions));
        }
        finally { _rebuildingHubActions = false; }
    }

    partial void OnHubActionIndexChanged(int value) => SyncHubCursor();

    private void SyncHubCursor()
    {
        for (int i = 0; i < HubActions.Count; i++) HubActions[i].IsCursor = i == HubActionIndex && (!IsPs6Theme || Ps6ListFocused) && (!IsXb360Theme || Xb360ToolsSubMode);
    }

    /// <summary>Guide held: jump to the power menu (XB360 uses its Exit row; the other themes the Power page).</summary>
    public void ShowPowerMenu()
    {
        if (IsXb360Theme)
        {
            Xb360BladeId = "main";
            Xb360ToolsSubMode = false;
            Xb360CenterIndex = Array.IndexOf(Xb360CenterItemKeys, "exit");
            return;
        }
        ActivePage = "power";
        if (IsPs6Theme) Ps6ListFocused = true;
    }

    private static QuickMenuHubActionVm Act(string glyph, string title, Action run, string sub = "", string key = "") =>
        new() { Glyph = glyph, Title = title, Subtitle = sub, Run = run, Key = key };

    /// <summary>True while a video or song is playing in the launcher; the guide then shows a compact media bar.</summary>
    [ObservableProperty] private bool _hasActiveMedia;
    public bool ShowMediaBar => HasActiveMedia && !IsMediaPage;
    partial void OnHasActiveMediaChanged(bool value) => OnPropertyChanged(nameof(ShowMediaBar));

    /// <summary>Screenshot / record / on-screen keyboard — shared by every guide layout.</summary>
    private System.Collections.Generic.IEnumerable<QuickMenuHubActionVm> SharedTools()
    {
        string cp = IsPlayingGame ? CurrentGamePlatform : "PC", ct = IsPlayingGame ? CurrentGameTitle : "Desktop";
        yield return Act("📷", "Screenshot", () => CaptureAfterDismiss(() => Services.CaptureService.TakeScreenshot(cp, ct)), "Saved to your Media folder", "screenshot");
        if (Services.CaptureService.IsRecording)
            yield return Act("⏺", "Stop Recording", () => CaptureAfterDismiss(() => { Services.CaptureService.StopRecording(); return null; }), "", "record");
        else
            yield return Act("🎥", "Record Screen", () => CaptureAfterDismiss(() => { Services.CaptureService.StartRecording(cp, ct); return null; }), "Saved to your Media folder", "record");
        yield return Act("⌨", "On-Screen Keyboard", OpenGameOsKeyboard, "Types into your game / app", "keyboard");
        foreach (var a in SplitScreenActions()) yield return a;
        if (Services.StreamHostService.IsBroadcasting || Services.StreamHostService.IsPublicBroadcast)
            yield return Act("⏹", "Stop Streaming", () => { OnDismiss?.Invoke(); _ = OnStopBroadcast?.Invoke(); }, "Ends your public broadcast", "broadcast");
        else if (OnStartBroadcast != null)
            yield return Act("📡", "Start Broadcasting", () => { OnDismiss?.Invoke(); _ = OnStartBroadcast(); }, "Anyone on your profile can watch", "broadcast");
    }

    /// <summary>Split-screen controls while a session runs: layout, zoom, and each player's drop / rejoin (the others' windows resize).</summary>
    private System.Collections.Generic.IEnumerable<QuickMenuHubActionVm> SplitScreenActions()
    {
        var st = Services.SplitScreenControlService.ReadState();
        if (st == null) yield break;
        string[] names = { "horizontal", "vertical", "grid2x2", "top2", "bottom2" };
        string[] labels = { "Side by side", "Top and bottom", "Quarters", "Two on top", "Two on bottom" };
        int cur = Array.IndexOf(names, st.Layout);
        int next = (cur + 1) % names.Length;
        yield return Act("▦", "Split-screen layout", () => { Services.SplitScreenControlService.Layout(names[next]); OnDismiss?.Invoke(); },
            $"Now: {(cur >= 0 ? labels[cur] : st.Layout)} · press for {labels[next]}", "splitlayout");
        yield return Act("⛶", st.Zoomed ? "Show all players" : "Zoom focused player",
            () => { Services.SplitScreenControlService.Zoom(); OnDismiss?.Invoke(); }, "", "splitzoom");
        foreach (var p in st.Players)
        {
            int n = p.N;
            string how = p.Input == "keyboard" ? "keyboard & mouse" : "controller";
            if (p.State == "playing" && st.Players.Count(x => x.State == "playing") > 1)
                yield return Act("🚪", $"Player {n} leaves", () => { Services.SplitScreenControlService.Drop(n); OnDismiss?.Invoke(); },
                    $"{how} · the others' windows resize", "splitdrop" + n);
            else if (p.State == "left")
                yield return Act("➕", $"Player {n} rejoins", () => { Services.SplitScreenControlService.Rejoin(n); OnDismiss?.Invoke(); },
                    $"{how} · windows resize to fit", "splitrejoin" + n);
        }
    }

    /// <summary>Wired by MainViewModel: starts / stops the public relay broadcast of this screen.</summary>
    public Func<System.Threading.Tasks.Task>? OnStartBroadcast { get; set; }
    public Func<System.Threading.Tasks.Task>? OnStopBroadcast { get; set; }

    /// <summary>Game OS's own controller-driven keyboard (never the Windows one); keys are typed into whatever is behind the guide.</summary>
    public OnScreenKeyboardViewModel Keyboard { get; } = new();

    private void OpenGameOsKeyboard() => Keyboard.OpenForTyping("Game OS Keyboard", Services.CaptureService.TypeIntoForeground);

    /// <summary>Routes a controller / keyboard key to the keyboard when it is open. Returns true if consumed.</summary>
    public bool HandleKeyboardKey(Avalonia.Input.Key key)
    {
        if (!Keyboard.IsOpen) return false;
        string? name = key switch
        {
            Avalonia.Input.Key.Up => "Up", Avalonia.Input.Key.Down => "Down",
            Avalonia.Input.Key.Left => "Left", Avalonia.Input.Key.Right => "Right",
            Avalonia.Input.Key.Enter => "A", Avalonia.Input.Key.X => "X", Avalonia.Input.Key.Y => "Y",
            Avalonia.Input.Key.Escape or Avalonia.Input.Key.BrowserBack => "B",
            _ => null
        };
        if (name != null) Keyboard.HandleKey(name);
        return true;
    }

    private System.Collections.Generic.IEnumerable<QuickMenuHubActionVm> BuildHubActions()
    {
        if (IsXb360Theme)
        {
            foreach (var t in SharedTools()) yield return t;
            if (HasAchievementsProgress) yield return Act("🏆", "Achievements", () => OpenAchievementsCommand.Execute(null), AchievementsLabel, "achievements");
            yield break;
        }

        if (IsWiiTheme)
        {
            if (IsFriendsPage)
            {
                yield return Act("↩", "Back", () => SelectHomeCommand.Execute(null));
                foreach (var friend in Friends.ToList())
                {
                    var name = friend.Username;
                    yield return Act("🎮", $"Invite {name}", () => InviteFriendCommand.Execute(name),
                        IsPlayingGame ? $"Join me in {CurrentGameTitle}" : "Start a game to invite", "invite");
                }
                if (Friends.Count == 0) yield return new QuickMenuHubActionVm { Glyph = "ℹ", Title = "No friends yet." };
                yield return Act("👥", "Open Friends", () => OpenFriendsPageCommand.Execute(null));
                yield break;
            }
            yield return Act("🏠", "Home", () => GoToGameOsHomeCommand.Execute(null), "", "home");
            yield return Act("🎮", "Recent", () => OpenLibraryPageCommand.Execute(null));
            yield return Act("👥", "Friends", () => SelectFriendsCommand.Execute(null));
            yield return Act("➕", "Add Friend", () => AddFriendCommand.Execute(null));
            yield return Act("📬", "Inbox", () => OpenInboxPageCommand.Execute(null));
            yield return Act("🌐", "Browser", () => OpenBrowserCommand.Execute(null));
            foreach (var t in SharedTools()) yield return t;
            if (IsPlayingGame) yield return Act("⏹", "Exit Game", () => ExitGameCommand.Execute(null));
            yield return Act("✕", "Close", () => DismissCommand.Execute(null));
            yield break;
        }

        switch (ActivePage)
        {
            case "home":
                yield return Act("🏠", "Home", () => GoToGameOsHomeCommand.Execute(null), "Back to desktop", "home");
                yield return Act("▶", "Resume", () => DismissCommand.Execute(null));
                if (IsPlayingGame) yield return Act("⏹", "Exit Game", () => ExitGameCommand.Execute(null), CurrentGameTitle);
                if (IsPlayingGame)
                {
                    yield return Act("📖", "Guides & Walkthroughs", () => SelectGuidesCommand.Execute(null), $"Saved links for {CurrentGameTitle}");
                    yield return Act("🌐", "Browser", () => OpenBrowserCommand.Execute(null), "Saved links & favourites - returns to your game");
                }
                foreach (var t in SharedTools()) yield return t;
                yield return Act("➕", "Add Friend", () => AddFriendCommand.Execute(null), "Send a friend request", "addfriend");
                if (HasAchievementsProgress) yield return Act("🏆", "Achievements", () => OpenAchievementsCommand.Execute(null), AchievementsLabel, "achievements");
                yield return Act("⚙", "Settings", () => OpenSettingsPageCommand.Execute(null), "", "settings");
                break;
            case "switcher":
                foreach (var item in SwitcherItems.ToList())
                {
                    var captured = item;
                    yield return Act(captured.IsActive ? "✓" : "🗂", captured.Title,
                        () => OpenPageFromSwitcherCommand.Execute(captured), captured.Subtitle);
                }
                break;
            case "recent":
                foreach (var game in RecentGames.ToList())
                {
                    var captured = game;
                    yield return Act("🎮", captured.EffectiveTitle, () => LaunchRecentGameCommand.Execute(captured), captured.Platform);
                }
                if (RecentGames.Count == 0) yield return new QuickMenuHubActionVm { Glyph = "ℹ", Title = "No recent games found." };
                break;
            case "notifications":
                yield return new QuickMenuHubActionVm { Glyph = "🔔", Title = $"Unread messages: {UnreadMessageCount}", Subtitle = LastMessagePreview };
                yield return Act("📬", "Open Inbox", () => OpenNotificationsPageCommand.Execute(null));
                break;
            case "downloads":
                yield return new QuickMenuHubActionVm { Glyph = "⬇", Title = $"Ready installs / updates: {PendingDownloadCount}" };
                yield return Act("▦", "Open Library", () => OpenDownloadsPageCommand.Execute(null));
                break;
            case "friends":
                yield return Act("➕", "Add Friend", () => AddFriendCommand.Execute(null), "Send a friend request", "addfriend");
                foreach (var f in Friends.ToList())
                {
                    var name = f.Username;
                    yield return Act("👤", $"View {name}", () => ViewFriendCommand.Execute(name), f.StatusLabel);
                    yield return Act("🎮", $"Invite {name}", () => InviteFriendCommand.Execute(name),
                        IsPlayingGame ? $"Join me in {CurrentGameTitle}" : "Start a game to invite", "invite");
                    yield return Act("💬", $"Message {name}", () => MessageFriendCommand.Execute(name));
                }
                yield return Act("👥", "Open Friends Page", () => OpenFriendsPageCommand.Execute(null));
                break;
            case "inbox":
                yield return new QuickMenuHubActionVm { Glyph = "📬", Title = $"Unread messages: {UnreadMessageCount}", Subtitle = LastMessagePreview };
                yield return Act("📬", "Open Inbox Page", () => OpenInboxPageCommand.Execute(null));
                break;
            case "media":
                RefreshMediaVolume();
                yield return Act("⏮", "Previous", () => MediaPreviousCommand.Execute(null));
                yield return Act("⏪", "Back", () => MediaSeekBackCommand.Execute(null));
                yield return Act("⏯", "Play / Pause", () => MediaPlayPauseCommand.Execute(null));
                yield return Act("⏩", "Forward", () => MediaSeekForwardCommand.Execute(null));
                yield return Act("⏭", "Next", () => MediaNextCommand.Execute(null));
                yield return Act("🔉", "Vol −", () => MediaVolumeDownCommand.Execute(null));
                yield return Act("🔊", "Vol +", () => MediaVolumeUpCommand.Execute(null));
                yield return Act("⛶", "Full Screen", () => MediaFullScreenCommand.Execute(null));
                if (IsVideoPlayerOpen?.Invoke() == true)
                {
                    yield return Act("🗗", "PiP", () => OnMediaTogglePip?.Invoke());
                    yield return Act("🖵", "Window", () => OnMediaToggleWindowFullscreen?.Invoke());
                    yield return Act("✕", "Close", () => OnMediaClosePlayer?.Invoke());
                }
                yield return Act("🎵", "Music", () => OpenMusicPageCommand.Execute(null));
                break;
            case "guides":
                yield return Act("🏠", "Home", () => GoToGameOsHomeCommand.Execute(null), "Dashboard");
                if (!IsPlayingGame)
                {
                    yield return new QuickMenuHubActionVm { Glyph = "ℹ", Title = "No game running.", Subtitle = "Start a game to see its saved walkthroughs." };
                    yield return Act("🌐", "Open Browser", () => OpenBrowserCommand.Execute(null));
                    break;
                }
                string gp = string.IsNullOrWhiteSpace(CurrentGamePlatform) ? "PC" : CurrentGamePlatform;
                string gt = CurrentGameTitle;
                var links = Services.GameLinksService.ForGame(gp, gt);
                var sections = new (string Title, Func<Services.GameLink, bool> Match)[]
                {
                    ("Walk Throughs", l => l.IsGuideLike),
                    ("Mods", l => l.Kind == Services.GameLink.KindMod),
                    ("Downloads", l => l.Kind == Services.GameLink.KindDownload),
                    ("Other", l => !l.IsGuideLike && l.Kind != Services.GameLink.KindMod && l.Kind != Services.GameLink.KindDownload),
                };
                foreach (var (sectionTitle, match) in sections)
                {
                    var inSection = links.Where(match).ToList();
                    if (inSection.Count == 0) continue;
                    yield return new QuickMenuHubActionVm { Glyph = "▾", Title = sectionTitle.ToUpperInvariant() };
                    foreach (var l in inSection)
                    {
                        var capturedLink = l;
                        yield return Act(capturedLink.Icon, capturedLink.Name, () => { OnOpenUrl?.Invoke(gp, gt, capturedLink.Url); OnDismiss?.Invoke(); }, capturedLink.Kind);
                    }
                }
                if (links.Count == 0)
                    yield return new QuickMenuHubActionVm { Glyph = "ℹ", Title = $"No saved links for {gt}.", Subtitle = "Open the browser from the game page to save walkthroughs." };
                yield return Act("🔍", "Search walkthrough", () => { OnOpenUrl?.Invoke(gp, gt, "https://duckduckgo.com/?q=" + Uri.EscapeDataString($"{gt} {gp} walkthrough")); OnDismiss?.Invoke(); });
                break;
            case "settings":
                yield return Act("⚙", "Open Settings", () => OpenSettingsPageCommand.Execute(null), "Full settings page", "settings");
                yield return Act("🎬", "Toggle intro video", () => QuickToggleIntroCommand.Execute(null));
                yield return Act("🗕", "Toggle minimise on launch", () => QuickToggleMinimizeCommand.Execute(null));
                yield return Act("🔔", "Toggle friend-online alerts", () => QuickToggleFriendOnlineCommand.Execute(null));
                break;
            case "browser":
                yield return Act("🌐", "Open Browser", () => OpenBrowserCommand.Execute(null), "Open the built-in web browser.");
                break;
            case "power":
                foreach (var a in SplitScreenActions()) yield return a;
                yield return Act("↩", "Sign Out", () => PowerSignOutCommand.Execute(null));
                yield return Act("🔁", "Switch Account", () => PowerSwitchAccountCommand.Execute(null));
                yield return Act("⏻", "Exit App", () => PowerExitApplicationCommand.Execute(null));
                break;
            case "achievements":
                foreach (var a in Achievements.Take(8))
                    yield return new QuickMenuHubActionVm { Glyph = a.StatusIcon, Title = a.Name, Subtitle = a.Description };
                yield return Act("↩", "Back", () => SelectHomeCommand.Execute(null));
                break;
        }
    }

    /// <summary>Closes the overlay first so it isn't part of the capture.</summary>
    private void CaptureAfterDismiss(Func<string?> capture)
    {
        OnDismiss?.Invoke();
        _ = System.Threading.Tasks.Task.Run(async () =>
        {
            await System.Threading.Tasks.Task.Delay(500);
            capture();
        });
    }

    /// <summary>Up / Down cursor inside the current page's action list (all four D-pad directions in the Wii bubble row).</summary>
    public void MoveHubItem(int delta)
    {
        if ((IsXb360Theme && !Xb360ToolsSubMode) || HubActions.Count == 0) return;
        if (IsPs6Theme && !Ps6ListFocused) return;
        int i = HubActionIndex;
        do
        {
            i += delta;
            if (i < 0 || i >= HubActions.Count) return;
        } while (!HubActions[i].IsActionable);
        HubActionIndex = i;
    }

    /// <summary>Runs the highlighted action. Returns false when there is none (caller falls back to page selection).</summary>
    private bool ActivateHubAction()
    {
        if (HubActionIndex < 0 || HubActionIndex >= HubActions.Count) return false;
        var run = HubActions[HubActionIndex].Run;
        if (run == null) return false;
        run();
        return true;
    }
}
