using System;
using System.ComponentModel;
using System.Linq;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Threading;
using Avalonia.VisualTree;
using GameLauncher.Services;
using GameLauncher.ViewModels;

namespace GameLauncher.Views;

public partial class MainWindow : Window
{
    private readonly DispatcherTimer _globalHotkeyPoller = new()
    {
        Interval = TimeSpan.FromMilliseconds(150)
    };
    private MainViewModel? _boundVm;
    private bool _globalHotkeyLatched;
    private bool _overlayUpLatched;
    private bool _overlayDownLatched;
    private bool _overlayLeftLatched;
    private bool _overlayRightLatched;
    private bool _overlayEnterLatched;
    private bool _overlaySpaceLatched;
    private bool _overlayEscapeLatched;
    private bool _overlayLbLatched;
    private bool _overlayRbLatched;

    // Separate overlay window for the global Quick Menu (shown over games without
    // restoring the full launcher — mirrors the Steam/NVIDIA overlay pattern).
    private QuickMenuWindow? _quickMenuWindow;
    private Window? _browserOverlayWindow;

    // ── XInput controller support ────────────────────────────────────────────
    private readonly XInputService _xinput = new();
    private readonly DispatcherTimer _xinputPoller = new()
    {
        Interval = TimeSpan.FromMilliseconds(150)
    };
    // Controller input injection — forwards active profile mappings to the running game.
    private readonly Services.ControllerInputInjector _controllerInjector = new();

    public MainWindow()
    {
        InitializeComponent();
        KeyDown += OnKeyDown;
        AddHandler(KeyDownEvent, OnFolderBrowserTunnel, RoutingStrategies.Tunnel);
        // A focused dashboard Button would otherwise swallow Enter/A and click itself instead of the highlighted tile.
        AddHandler(KeyDownEvent, OnDashboardEnterTunnel, RoutingStrategies.Tunnel);
        AddHandler(KeyDownEvent, OnSettingsTunnel, RoutingStrategies.Tunnel);
        DataContextChanged += OnDataContextChanged;
        Opened += (_, _) => RefreshGlobalHotkeyPolling();
        Closed += OnMainWindowClosed;
        _globalHotkeyPoller.Tick += OnGlobalHotkeyTick;
        _xinputPoller.Tick += OnXInputTick;
        WireXInputCallbacks();
        WireIdleCursorHide();
    }

    private readonly DispatcherTimer _cursorIdleTimer = new() { Interval = TimeSpan.FromSeconds(5) };
    private Point _lastPointer;

    // Hide the mouse cursor after 5s without movement; it stays hidden until the mouse moves or is clicked again.
    private void WireIdleCursorHide()
    {
        _cursorIdleTimer.Tick += (_, _) => { _cursorIdleTimer.Stop(); Classes.Set("cursor-hidden", true); };
        AddHandler(PointerMovedEvent, (_, e) =>
        {
            var p = e.GetPosition(this);
            if (p == _lastPointer) return; // layout changes can re-raise a move without real motion
            _lastPointer = p;
            ShowCursorAndRestartIdle();
        }, RoutingStrategies.Tunnel, handledEventsToo: true);
        AddHandler(PointerPressedEvent, (_, _) => ShowCursorAndRestartIdle(), RoutingStrategies.Tunnel, handledEventsToo: true);
        Opened += (_, _) => _cursorIdleTimer.Start();
        Closed += (_, _) => _cursorIdleTimer.Stop();
    }

    private void ShowCursorAndRestartIdle()
    {
        Classes.Set("cursor-hidden", false);
        _cursorIdleTimer.Stop();
        _cursorIdleTimer.Start();
    }

    private void OnFolderBrowserTunnel(object? sender, KeyEventArgs e)
    {
        if (DataContext is MainViewModel vm && HandleFolderBrowserKey(vm, e.Key))
            e.Handled = true;
    }

    private void OnMainWindowClosed(object? sender, EventArgs e)
    {
        NotificationBanner.Shutdown();
        _globalHotkeyPoller.Stop();
        _xinputPoller.Stop();
        _quickMenuWindow?.Close();
        _quickMenuWindow = null;
        _browserOverlayWindow?.Close();
        _browserOverlayWindow = null;
    }

    /// <summary>
    /// Shows / hides the browser in an always-on-top borderless window above the running game.
    /// The page's own BrowserView is moved into the window and handed back when it closes.
    /// </summary>
    private void SetBrowserOverlay(bool show)
    {
        var host = this.FindControl<Border>("BrowserHost");
        var view = this.FindControl<BrowserView>("BrowserPage");
        if (host == null || view == null) return;

        if (!show)
        {
            _browserOverlayWindow?.Hide();
            if (_browserOverlayWindow != null) _browserOverlayWindow.Content = null;
            if (host.Child == null) host.Child = view;
            return;
        }

        _browserOverlayWindow ??= new Window
        {
            SystemDecorations = SystemDecorations.None,
            ShowInTaskbar = false,
            Topmost = true,
            Background = Avalonia.Media.Brushes.Black,
        };
        host.Child = null;
        _browserOverlayWindow.Content = view;

        if (Screens.Primary is { } screen)
        {
            var wa = screen.WorkingArea;
            _browserOverlayWindow.Position = new Avalonia.PixelPoint(wa.X, wa.Y);
            _browserOverlayWindow.Width = wa.Width / screen.Scaling;
            _browserOverlayWindow.Height = wa.Height / screen.Scaling;
        }
        _browserOverlayWindow.Show();
        if (_browserOverlayWindow.TryGetPlatformHandle() is { } handle && OperatingSystem.IsWindows())
        {
            NativeMethods.SetWindowPos(handle.Handle, NativeMethods.HWND_TOPMOST, 0, 0, 0, 0,
                NativeMethods.SWP_NOMOVE | NativeMethods.SWP_NOSIZE | NativeMethods.SWP_SHOWWINDOW);
            NativeMethods.SetForegroundWindow(handle.Handle);
        }
    }

    private void OnDataContextChanged(object? sender, EventArgs e)
    {
        if (_boundVm != null)
        {
            _boundVm.PropertyChanged -= OnMainViewModelPropertyChanged;
            _boundVm.SettingsVm.SettingsApplied -= RefreshGlobalHotkeyPolling;
        }

        if (DataContext is MainViewModel vm)
        {
            _boundVm = vm;
            vm.PropertyChanged += OnMainViewModelPropertyChanged;
            vm.SettingsVm.SettingsApplied += RefreshGlobalHotkeyPolling;

            // Capture the window state at the time of minimise so we can restore
            // to the same state (FullScreen, Normal, Maximized) when the game exits.
            WindowState _stateBeforeMinimize = WindowState;

            vm.MinimizeWindowRequested = () =>
            {
                _stateBeforeMinimize = WindowState;
                WindowState = WindowState.Minimized;
            };
            vm.RestoreWindowRequested  = () =>
            {
                WindowState = _stateBeforeMinimize;
                Activate();
            };
            vm.BrowserOverlayRequested = show => Dispatcher.UIThread.Post(() => SetBrowserOverlay(show));
            vm.BringToForegroundRequested = () =>
            {
                if (WindowState == WindowState.Minimized)
                    WindowState = _stateBeforeMinimize;
                Activate();
            };
            // Wire the "Update available" dialog so it shows a native message box.
            vm.ShowUpdateDialogRequested = async tag =>
            {
                var dialog = new Avalonia.Controls.Window
                {
                    Title           = "Update Available",
                    Width           = 360,
                    Height          = 180,
                    CanResize       = false,
                    ShowInTaskbar   = false,
                    WindowStartupLocation = Avalonia.Controls.WindowStartupLocation.CenterOwner,
                    SystemDecorations = Avalonia.Controls.SystemDecorations.Full,
                };

                bool updateNow = false;
                var tcs = new System.Threading.Tasks.TaskCompletionSource<bool>();

                var updateBtn = new Avalonia.Controls.Button
                {
                    Content = "Update Now",
                    Margin  = new Avalonia.Thickness(0, 0, 8, 0),
                    Padding = new Avalonia.Thickness(16, 8),
                };
                var laterBtn = new Avalonia.Controls.Button
                {
                    Content = "Update Later",
                    Padding = new Avalonia.Thickness(16, 8),
                };
                updateBtn.Click += (_, _) => { updateNow = true; dialog.Close(); };
                laterBtn.Click  += (_, _) => { dialog.Close(); };
                dialog.Closed   += (_, _) => tcs.TrySetResult(updateNow);

                dialog.Content = new Avalonia.Controls.StackPanel
                {
                    Margin  = new Avalonia.Thickness(24),
                    Spacing = 16,
                    Children =
                    {
                        new Avalonia.Controls.TextBlock
                        {
                            Text         = $"Game.OS {tag} is available.",
                            FontSize     = 16,
                            FontWeight   = Avalonia.Media.FontWeight.SemiBold,
                            TextWrapping = Avalonia.Media.TextWrapping.Wrap,
                        },
                        new Avalonia.Controls.TextBlock
                        {
                            Text         = "Do you want to download and install it now?",
                            TextWrapping = Avalonia.Media.TextWrapping.Wrap,
                        },
                        new Avalonia.Controls.StackPanel
                        {
                            Orientation = Avalonia.Layout.Orientation.Horizontal,
                            Children    = { updateBtn, laterBtn },
                        },
                    },
                };

                await dialog.ShowDialog(this);
                return await tcs.Task;
            };
            RefreshGlobalHotkeyPolling();
            if (OperatingSystem.IsWindows() && !_xinputPoller.IsEnabled)
                _xinputPoller.Start();
        }
        else
        {
            _boundVm = null;
            RefreshGlobalHotkeyPolling();
            _xinputPoller.Stop();
        }
    }

    /// <summary>
    /// Handles global keyboard and gamepad navigation.
    /// Xbox / PlayStation controllers connected via XInput/DirectInput are reported
    /// as standard keyboard keys by Windows:
    ///   Escape / B-button  → close overlays / go back / close nav menu
    ///   Enter / A-button   → confirm; when nav open, navigates to highlighted item
    ///   Left               → open nav sidebar (when not in detail / text input / at dashboard card 0)
    ///   Right              → close nav sidebar (when open)
    ///   Up / Down          → when nav open: move highlight without switching; on dash: scroll cards;
    ///                        in library: scroll game list
    ///   PageUp  / LB       → navigate to previous page (always available)
    ///   PageDown / RB      → navigate to next page (always available)
    ///   F5                 → refresh / reload library
    ///   Left Shift + Left Ctrl → toggle Quick Menu overlay
    ///   Y                  → focus search box (library / store)
    ///   X                  → cycle filter (library platform / store platform)
    /// </summary>
    /// <summary>
    /// After a navigation key, scrolls the highlighted (focused / active) item into view so the
    /// page and side lists follow the controller cursor.
    /// </summary>
    private void ScheduleScrollHighlightedIntoView()
    {
        Dispatcher.UIThread.Post(() =>
        {
            var target = this.GetVisualDescendants().OfType<Control>().FirstOrDefault(c =>
                c.IsEffectivelyVisible &&
                (c.Classes.Contains("focused") ||
                 (c.Classes.Contains("active") && c.Classes.Contains("settings-nav-item"))));
            target?.BringIntoView();
        }, DispatcherPriority.Background);
    }

    /// <summary>
    /// Controller-friendly drop-downs: while any ComboBox is open, Up/Down move the highlighted
    /// choice, A/Enter confirms and B/Esc closes it — wherever the ComboBox lives.
    /// Returns true when the key was consumed.
    /// </summary>
    private bool HandleOpenComboBoxKey(Key key)
    {
        var focused = FocusManager?.GetFocusedElement() as Control;
        var combo = focused as ComboBox ?? focused?.GetVisualAncestors().OfType<ComboBox>().FirstOrDefault();
        if (combo is not { IsDropDownOpen: true }) return false;

        int count = combo.ItemCount;
        switch (key)
        {
            case Key.Up:
            case Key.Down:
                if (count > 0)
                {
                    int cur = combo.SelectedIndex;
                    int next = Math.Clamp((cur < 0 ? 0 : cur) + (key == Key.Up ? -1 : 1), 0, count - 1);
                    combo.SelectedIndex = next;
                    combo.ContainerFromIndex(next)?.BringIntoView();
                }
                return true;
            case Key.Enter:
            case Key.Escape:
            case Key.BrowserBack:
                combo.IsDropDownOpen = false;
                combo.Focus(NavigationMethod.Directional);
                return true;
            case Key.Left:
            case Key.Right:
                return true;
        }
        return false;
    }

    /// <summary>
    /// ComboBox and Slider swallow Up/Down (and a closed ComboBox opens/changes itself), which trapped the
    /// controller cursor inside them. In Settings we intercept first: Up/Down always move between controls,
    /// Left/Right change a drop-down's value in place, A opens it, and Left/Right adjust sliders natively.
    /// </summary>
    private void OnSettingsTunnel(object? sender, KeyEventArgs e)
    {
        if (DataContext is not MainViewModel { IsSettings: true } vm || vm.FolderBrowserVm.IsOpen) return;
        if (HandleSettingsKeyboard(vm.SettingsVm, e.Key)) { e.Handled = true; return; }
        var focused = FocusManager?.GetFocusedElement() as Control;
        if (vm.SettingsVm.IsXboxSettingsTheme && !vm.SettingsVm.IsXboxSettingsDetailOpen)
        {
            if (e.Key is Key.Up or Key.Down or Key.Left or Key.Right or Key.Enter or Key.Escape or Key.BrowserBack or Key.PageUp or Key.PageDown &&
                HandleSettingsKey(vm, e.Key, false)) e.Handled = true;
            return;
        }
        if (!_settingsInContent)
        {
            if (focused?.Classes.Contains("settings-nav-item") == true &&
                e.Key is Key.Up or Key.Down or Key.Right or Key.Enter or Key.Escape or Key.BrowserBack &&
                HandleSettingsKey(vm, e.Key, false)) e.Handled = true;
            return;
        }
        var combo = focused as ComboBox ?? focused?.GetVisualAncestors().OfType<ComboBox>().FirstOrDefault();
        if (combo is { IsDropDownOpen: true }) return;

        if (combo != null && e.Key is Key.Left or Key.Right && combo.ItemCount > 0)
        {
            int n = combo.ItemCount;
            combo.SelectedIndex = ((combo.SelectedIndex < 0 ? 0 : combo.SelectedIndex) + (e.Key == Key.Right ? 1 : -1) + n) % n;
            e.Handled = true;
            return;
        }
        if ((combo != null || focused is Slider) && e.Key is Key.Up or Key.Down or Key.Enter or Key.Escape or Key.BrowserBack
            && HandleSettingsKey(vm, e.Key, false))
            e.Handled = true;
    }

    private void OnDashboardEnterTunnel(object? sender, KeyEventArgs e)
    {
        if (e.Key != Key.Enter || e.Source is not Button) return;
        if (DataContext is not MainViewModel vm || !vm.IsHome || vm.ShowQuickMenu || vm.IsNavExpanded || vm.ShowDetail || vm.ShowFriendProfile) return;
        string theme = vm.SettingsVm.DesignTheme;
        if (!DashboardCatalog.IsXb360(theme) && !vm.DashboardVm.Options.IsXbOne) return;
        OnKeyDown(sender, e);
    }

    private void OnKeyDown(object? sender, KeyEventArgs e)
    {
        ScheduleScrollHighlightedIntoView();
        Services.NavSoundService.PlayForKey(e.Key);
        if (DataContext is not MainViewModel vm) return;

        if (HandleFolderBrowserKey(vm, e.Key)) { e.Handled = true; return; }

        if (vm.IsSettings && HandleSettingsKeyboard(vm.SettingsVm, e.Key)) { e.Handled = true; return; }

        if (HandleOpenComboBoxKey(e.Key)) { e.Handled = true; return; }

        if (vm.ShowFirstRun)
        {
            if (HandleFirstRunKey(vm, e.Key)) e.Handled = true;
            return;
        }

        if (!vm.ShowLogin && HandleGameMenuKey(vm, e.Key)) { e.Handled = true; return; }

        if (vm.ShowLogin)
        {
            if (!IsTextInputFocused() && HandleLoginKey(vm, e.Key)) e.Handled = true;
            return;
        }

        // Left Shift + Left Ctrl → Quick Menu toggle (takes priority).
        // Handle both orderings: user may press Shift first then Ctrl, or Ctrl first then Shift.
        bool isShiftCtrl = (e.Key == Key.LeftCtrl  && e.KeyModifiers.HasFlag(KeyModifiers.Shift)) ||
                           (e.Key == Key.LeftShift && e.KeyModifiers.HasFlag(KeyModifiers.Control));
        if (isShiftCtrl)
        {
            vm.ToggleQuickMenu();
            e.Handled = true;
            return;
        }

        // While quick menu is open, prioritize quick-menu navigation.
        if (vm.ShowQuickMenu)
        {
            bool textInputFocused = IsTextInputFocused();
            if (!textInputFocused && vm.QuickMenuVm.HandleKeyboardKey(e.Key)) { e.Handled = true; return; }
            bool isXb360QuickMenu = vm.QuickMenuVm.IsXb360Theme;
            switch (e.Key)
            {
                case Key.Left:
                    if (!textInputFocused)
                    {
                        if (isXb360QuickMenu) vm.QuickMenuVm.MoveXb360Blade(-1);
                        else vm.QuickMenuVm.MoveHubSelection(-1);
                    }
                    e.Handled = true;
                    return;
                case Key.Right:
                    if (!textInputFocused)
                    {
                        if (isXb360QuickMenu) vm.QuickMenuVm.MoveXb360Blade(1);
                        else vm.QuickMenuVm.MoveHubSelection(1);
                    }
                    e.Handled = true;
                    return;
                // LB / RB → blade navigation (PageUp = LB, PageDown = RB).
                case Key.PageUp:
                    if (!textInputFocused)
                    {
                        if (isXb360QuickMenu) vm.QuickMenuVm.CycleXb360Blade(-1);
                        else vm.QuickMenuVm.MoveHubSelection(-1);
                    }
                    e.Handled = true;
                    return;
                case Key.PageDown:
                    if (!textInputFocused)
                    {
                        if (isXb360QuickMenu) vm.QuickMenuVm.CycleXb360Blade(1);
                        else vm.QuickMenuVm.MoveHubSelection(1);
                    }
                    e.Handled = true;
                    return;
                case Key.Up:
                    if (!textInputFocused)
                    {
                        if (isXb360QuickMenu) vm.QuickMenuVm.MoveXb360CenterItem(-1);
                        else vm.QuickMenuVm.MoveHubItem(-1);
                    }
                    e.Handled = true;
                    return;
                case Key.Down:
                    if (!textInputFocused)
                    {
                        if (isXb360QuickMenu) vm.QuickMenuVm.MoveXb360CenterItem(1);
                        else vm.QuickMenuVm.MoveHubItem(1);
                    }
                    e.Handled = true;
                    return;
                case Key.Enter:
                case Key.Space:
                    if (!textInputFocused) vm.QuickMenuVm.ActivateSelectedHub();
                    e.Handled = true;
                    return;
                // Y button → navigate to Game OS Home / Dashboard.
                case Key.Y:
                    if (!textInputFocused && isXb360QuickMenu) vm.QuickMenuVm.GoToGameOsHomeCommand.Execute(null);
                    e.Handled = true;
                    return;
                case Key.Escape:
                case Key.BrowserBack:
                    if (!vm.QuickMenuVm.HandleBackNavigation())
                        vm.ShowQuickMenu = false;
                    e.Handled = true;
                    return;
                default:
                    // Block all remaining key events from reaching the background Game OS.
                    e.Handled = true;
                    return;
            }
        }

        // ── Wii / Switch game card open: it owns the keys ──
        if (vm.ShowGameCard && !vm.ShowQuickMenu && !IsTextInputFocused() && HandleGameCardKey(vm, e.Key))
        {
            e.Handled = true;
            return;
        }

        // ── Nav sidebar open: Up/Down move highlight; Enter navigates to highlighted item ──
        if (vm.IsNavExpanded && !vm.ShowDetail && !vm.ShowFriendProfile && !IsTextInputFocused())
        {
            switch (e.Key)
            {
                case Key.Up:
                    vm.NavHighlightIndex = Math.Max(0, vm.NavHighlightIndex - 1);
                    e.Handled = true;
                    return;
                case Key.Down:
                    vm.NavHighlightIndex = Math.Min(_navPages.Length - 1, vm.NavHighlightIndex + 1);
                    e.Handled = true;
                    return;
                case Key.Enter:
                case Key.Space:
                    // Navigate to highlighted item and close sidebar
                    vm.NavigateCommand.Execute(_navPages[vm.NavHighlightIndex]);
                    e.Handled = true;
                    return;
                case Key.Escape:
                case Key.BrowserBack:
                    vm.IsNavExpanded = false;
                    e.Handled = true;
                    return;
                case Key.Right:
                    // Right closes the nav sidebar
                    vm.IsNavExpanded = false;
                    e.Handled = true;
                    return;
            }
        }

        // Built-in capture viewer owns B / Esc / X / arrows while it is open
        if (vm.ShowDetail && !vm.ShowQuickMenu && vm.DetailVm.HandleViewerKey(e.Key))
        {
            e.Handled = true;
            return;
        }

        // Game detail: arrow keys move the highlight between every control on the page
        if (vm.ShowDetail && !vm.ShowQuickMenu && !IsTextInputFocused() &&
            e.Key is Key.Up or Key.Down or Key.Left or Key.Right &&
            DetailHost?.HandleNavKey(e.Key, activateWithEnter: false) == true)
        {
            e.Handled = true;
            return;
        }

        // XB360 dashboard navigation
        bool isXb360 = DashboardCatalog.IsXb360(vm.SettingsVm.DesignTheme);
        if (vm.IsHome && (isXb360 && vm.DashboardVm.Options.IsXb360Kinetic || vm.DashboardVm.Options.IsXbOne) && !vm.IsNavExpanded && !vm.ShowDetail && !vm.ShowFriendProfile && !IsTextInputFocused()
            && e.Key is Key.Left or Key.Right or Key.Up or Key.Down or Key.Enter or Key.PageUp or Key.PageDown or Key.X)
        {
            var kr = vm.DashboardVm.HandleKineticKey(e.Key.ToString());
            if (kr == KineticKeyResult.OpenNav) OpenNavWithCurrentHighlight(vm);
            if (kr != KineticKeyResult.NotHandled) { e.Handled = true; return; }
        }
        if (vm.IsHome && isXb360 && !vm.DashboardVm.Options.IsXb360Kinetic && !vm.IsNavExpanded && !vm.ShowDetail && !vm.ShowFriendProfile && !IsTextInputFocused())
        {
            switch (e.Key)
            {
                case Key.Left:
                    vm.DashboardVm.MoveXb360Blade(-1);
                    e.Handled = true;
                    return;
                case Key.Right:
                    vm.DashboardVm.MoveXb360Blade(1);
                    e.Handled = true;
                    return;
                case Key.Up:
                    vm.DashboardVm.MoveXb360GameFocus(-1);
                    e.Handled = true;
                    return;
                case Key.Down:
                    vm.DashboardVm.MoveXb360GameFocus(1);
                    e.Handled = true;
                    return;
                case Key.PageUp:
                    vm.DashboardVm.MoveXb360Blade(-1);
                    e.Handled = true;
                    return;
                case Key.PageDown:
                    vm.DashboardVm.MoveXb360Blade(1);
                    e.Handled = true;
                    return;
                case Key.Enter:
                    vm.DashboardVm.ActivateXb360();
                    e.Handled = true;
                    return;
                case Key.X:
                    vm.DashboardVm.PlayXb360FocusedGameCommand.Execute(null);
                    e.Handled = true;
                    return;
            }
        }

        // Wii Menu dashboard: 4×3 channel grid, edge keys flip pages
        bool isWiiDash = string.Equals(vm.SettingsVm.DesignTheme, "Wii", StringComparison.OrdinalIgnoreCase);
        if (vm.IsHome && isWiiDash && !vm.ShowQuickMenu && !vm.IsNavExpanded && !vm.ShowDetail && !vm.ShowFriendProfile && !IsTextInputFocused())
        {
            if (HandleWiiDashboardKey(vm, e.Key))
            {
                e.Handled = true;
                return;
            }
        }

        // Default dashboard: hero, Continue Playing cards, Media cards and Recent Achievements
        bool isDefaultDash = string.Equals(vm.SettingsVm.DesignTheme, "Default", StringComparison.OrdinalIgnoreCase);
        if (vm.IsHome && isDefaultDash && !vm.ShowQuickMenu && !vm.IsNavExpanded && !vm.ShowDetail && !vm.ShowFriendProfile && !IsTextInputFocused())
        {
            switch (e.Key)
            {
                case Key.Right:
                    vm.DashboardVm.MoveDefaultFocus(1, 0);
                    e.Handled = true;
                    return;
                case Key.Down:
                    vm.DashboardVm.MoveDefaultFocus(0, 1);
                    e.Handled = true;
                    return;
                case Key.Left:
                    if (vm.DashboardVm.IsAtDefaultFirstItem) OpenNavWithCurrentHighlight(vm);
                    else vm.DashboardVm.MoveDefaultFocus(-1, 0);
                    e.Handled = true;
                    return;
                case Key.Up:
                    vm.DashboardVm.MoveDefaultFocus(0, -1);
                    e.Handled = true;
                    return;
                case Key.Enter:
                    vm.DashboardVm.OpenDefaultFocused();
                    e.Handled = true;
                    return;
                case Key.X:
                    vm.DashboardVm.PlayDefaultFocused();
                    e.Handled = true;
                    return;
            }
        }

        if (vm.IsHome && string.Equals(vm.SettingsVm.DesignTheme, "Switch", StringComparison.OrdinalIgnoreCase)
            && !vm.ShowQuickMenu && !vm.IsNavExpanded && !vm.ShowDetail && !vm.ShowFriendProfile && !IsTextInputFocused()
            && e.Key is Key.Left or Key.Right or Key.Up or Key.Down or Key.Enter
            && vm.DashboardVm.HandleSwitchBarKey(e.Key.ToString()))
        {
            e.Handled = true;
            return;
        }

        if (vm.IsHome && !vm.ShowQuickMenu && !vm.IsNavExpanded && !vm.ShowDetail && !vm.ShowFriendProfile && !IsTextInputFocused()
            && TrySteamDashboardKey(vm, e.Key))
        {
            e.Handled = true;
            return;
        }

        // PS5/Switch dashboard navigation
        bool usesCardDashboardNavigation =
            string.Equals(vm.SettingsVm.DesignTheme, "PS5", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(vm.SettingsVm.DesignTheme, "PS6", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(vm.SettingsVm.DesignTheme, "Switch", StringComparison.OrdinalIgnoreCase);
        if (vm.IsHome && usesCardDashboardNavigation && !vm.ShowQuickMenu && !vm.IsNavExpanded && !vm.ShowDetail && !vm.ShowFriendProfile && !IsTextInputFocused())
        {
            bool isPs6Dashboard = string.Equals(vm.SettingsVm.DesignTheme, "PS6", StringComparison.OrdinalIgnoreCase);
            if (isPs6Dashboard && vm.DashboardVm.HandlePs6DockKey(e.Key))
            {
                e.Handled = true;
                return;
            }
            if (!isPs6Dashboard &&
                string.Equals(vm.SettingsVm.DesignTheme, "PS5", StringComparison.OrdinalIgnoreCase) &&
                vm.DashboardVm.HandlePs5ShelfKey(e.Key))
            {
                e.Handled = true;
                return;
            }
            switch (e.Key)
            {
                case Key.Right:
                    vm.DashboardVm.MoveFocus(1);
                    e.Handled = true;
                    return;
                case Key.Left:
                    // At first card (index 0) or no focused card → open nav menu
                    if (vm.DashboardVm.IsAtFirstTile)
                    {
                        OpenNavWithCurrentHighlight(vm);
                        e.Handled = true;
                        return;
                    }
                    vm.DashboardVm.MoveFocus(-1);
                    e.Handled = true;
                    return;
                case Key.Down:
                    // Nothing below the tile row → open the nav menu
                    OpenNavWithCurrentHighlight(vm);
                    e.Handled = true;
                    return;
                case Key.Up:
                    // Move to previous recent game card (same as Left but stays on dash)
                    if (!vm.DashboardVm.IsAtFirstTile)
                        vm.DashboardVm.MoveFocus(-1);
                    e.Handled = true;
                    return;
                case Key.Enter:
                    // A button on a focused card → open game detail/info page
                    vm.DashboardVm.ActivateFocusedTile();
                    e.Handled = true;
                    return;
                case Key.X:
                    // X → launch the highlighted game
                    vm.DashboardVm.LaunchFocusedTile();
                    e.Handled = true;
                    return;
                case Key.Apps:
                    vm.DashboardVm.MenuFocusedTile();
                    e.Handled = true;
                    return;
            }
        }

        if (!vm.IsSettings) _settingsInContent = false;
        // Settings controller navigation (left menu ↔ right content)
        if (vm.IsSettings && !vm.ShowDetail && !vm.ShowFriendProfile && !vm.IsNavExpanded)
        {
            if (HandleSettingsKey(vm, e.Key, IsTextInputFocused()))
            {
                e.Handled = true;
                return;
            }
        }

        // Media (Movies & TV / Music) controller navigation
        if (vm.IsMediaOrMusic && !vm.ShowDetail && !vm.ShowFriendProfile && !vm.IsNavExpanded)
        {
            if (HandleMediaKey(vm, e.Key))
            {
                e.Handled = true;
                return;
            }
        }

        // Library controller navigation (when not in a text input so Y can open search)
        if (vm.IsLibrary && !vm.ShowDetail && !vm.ShowFriendProfile && !vm.IsNavExpanded)
        {
            if (HandleLibraryKey(vm, e.Key, IsTextInputFocused()))
            {
                e.Handled = true;
                return;
            }
        }

        // Downloads controller navigation
        if (vm.IsDownloads && !vm.ShowDetail && !vm.ShowFriendProfile && !vm.IsNavExpanded && !IsTextInputFocused())
        {
            if (HandleDownloadsKey(vm, e.Key))
            {
                e.Handled = true;
                return;
            }
        }

        // Friends / Inbox controller navigation
        if ((vm.IsFriends || vm.IsInbox) && !vm.ShowDetail && !vm.ShowFriendProfile && !vm.IsNavExpanded && !IsTextInputFocused())
        {
            if (HandleSocialKey(vm, e.Key))
            {
                e.Handled = true;
                return;
            }
        }

        // Store controller navigation
        if (vm.IsStore && !vm.ShowDetail && !vm.ShowFriendProfile && !vm.IsNavExpanded)
        {
            if (HandleStoreKey(vm, e.Key, IsTextInputFocused()))
            {
                e.Handled = true;
                return;
            }
        }

        switch (e.Key)
        {
            // Navigate back from a detail or friend-profile overlay
            // Also close nav sidebar when open
            case Key.Escape:
            case Key.BrowserBack:
                if (vm.ShowQuickMenu)
                {
                    if (!vm.QuickMenuVm.HandleBackNavigation())
                        vm.ShowQuickMenu = false;
                    e.Handled = true;
                }
                else if (vm.ShowDetail)
                {
                    if (DetailHost != null) DetailHost.HandleBack();
                    else vm.DetailVm.CloseCommand.Execute(null);
                    e.Handled = true;
                }
                else if (vm.ShowFriendProfile)
                {
                    vm.CloseFriendProfileCommand.Execute(null);
                    e.Handled = true;
                }
                else if (vm.IsNavExpanded)
                {
                    vm.IsNavExpanded = false;
                    e.Handled = true;
                }
                else if (vm.IsLibrary && !IsTextInputFocused())
                {
                    vm.NavigateCommand.Execute("dashboard");
                    e.Handled = true;
                }
                break;

            // LB / PageUp → previous page (always works regardless of nav state)
            case Key.PageUp:
                if (!vm.ShowDetail && !vm.ShowFriendProfile)
                {
                    NavigatePrev(vm);
                    e.Handled = true;
                }
                break;

            // RB / PageDown → next page (always works regardless of nav state)
            case Key.PageDown:
                if (!vm.ShowDetail && !vm.ShowFriendProfile)
                {
                    NavigateNext(vm);
                    e.Handled = true;
                }
                break;

            // Left arrow → open the nav sidebar (when not in a text input and not on the
            // dashboard — on the dashboard Left is consumed by game-card scrolling above).
            case Key.Left:
                if (!vm.ShowDetail && !vm.ShowFriendProfile && !IsTextInputFocused() && !vm.IsHome)
                {
                    if (!vm.IsNavExpanded)
                    {
                        OpenNavWithCurrentHighlight(vm);
                        e.Handled = true;
                    }
                }
                break;

            // Right arrow → close the nav sidebar (when open)
            case Key.Right:
                if (!vm.ShowDetail && !vm.ShowFriendProfile && !IsTextInputFocused())
                {
                    if (vm.IsNavExpanded)
                    {
                        vm.IsNavExpanded = false;
                        e.Handled = true;
                    }
                }
                break;
        }
    }

    /// <summary>
    /// Opens the nav sidebar and initialises the highlight to the currently active page,
    /// so the user sees their current position when navigating with Up/Down.
    /// </summary>
    /// <summary>Steam Big Picture dashboard: D-pad / A / X / Y / bumpers move the highlight across games, tabs and shelf.</summary>
    private static bool TrySteamDashboardKey(MainViewModel vm, Key key) =>
        string.Equals(vm.SettingsVm.DesignTheme, "SteamBPM", StringComparison.OrdinalIgnoreCase)
        && vm.DashboardVm.HandleSteamKey(key, () => OpenNavWithCurrentHighlight(vm));

    private static void OpenNavWithCurrentHighlight(MainViewModel vm)
    {
        int pageIdx = System.Array.IndexOf(_navPages, vm.ActivePage);
        vm.NavHighlightIndex = pageIdx >= 0 ? pageIdx : 0;
        vm.IsNavExpanded = true;
    }

    // ── Settings page navigation ──────────────────────────────────────────
    private static readonly string[] _settingsSections =
        ["app", "account", "notifications", "emulator", "playtime", "downloads", "saves", "sync",
         "design", "customise", "media", "network", "controller", "browser",
         "system", "developer", "about"];

    /// <summary>True while the D-pad cursor is in the right-hand settings content.</summary>
    private bool _settingsInContent;

    private SettingsView? FindSettingsView() =>
        this.GetVisualDescendants().OfType<SettingsView>().FirstOrDefault();

    private static bool IsSettingsContentControl(Control c) =>
        c.Focusable && c.IsEffectivelyVisible && c.IsEffectivelyEnabled && c.IsTabStop &&
        !c.Classes.Contains("settings-nav-item") && !c.Classes.Contains("settings-chrome") &&
        !c.Classes.Contains("xbox-group") && !c.Classes.Contains("xbox-tile") &&
        (c is Button or ToggleButton or ToggleSwitch or ComboBox or TextBox or Slider or NumericUpDown);

    private bool EnterSettingsContent()
    {
        var view = FindSettingsView();
        var first = view?.GetVisualDescendants().OfType<Control>().FirstOrDefault(IsSettingsContentControl);
        if (first == null) return false;
        first.Focus(NavigationMethod.Directional);
        first.BringIntoView();
        return true;
    }

    private void FocusSettingsCategory()
    {
        var active = FindSettingsView()?.GetVisualDescendants().OfType<Button>()
            .FirstOrDefault(b => b.Classes.Contains("settings-nav-item") && b.Classes.Contains("active"));
        active?.Focus(NavigationMethod.Directional);
        active?.BringIntoView();
    }

    private static bool HandleSettingsKeyboard(SettingsViewModel settings, Key key)
    {
        if (!settings.SettingsKeyboard.IsOpen) return false;
        var name = key switch
        {
            Key.Up => "Up", Key.Down => "Down", Key.Left => "Left", Key.Right => "Right",
            Key.Enter => "A", Key.Escape or Key.BrowserBack => "B", Key.X => "X", Key.Y => "Y",
            _ => ""
        };
        if (name.Length > 0) settings.SettingsKeyboard.HandleKey(name);
        return true;
    }

    private void ActivateSettingsFocused()
    {
        switch (FocusManager?.GetFocusedElement())
        {
            case ToggleSwitch t: t.SetCurrentValue(ToggleSwitch.IsCheckedProperty, !(t.IsChecked ?? false)); break;
            case RadioButton t: t.SetCurrentValue(ToggleButton.IsCheckedProperty, true); break;
            case ToggleButton t: t.SetCurrentValue(ToggleButton.IsCheckedProperty, !(t.IsChecked ?? false)); break;
            case Button b:
                if (b.Command is { } command)
                {
                    if (command.CanExecute(b.CommandParameter)) command.Execute(b.CommandParameter);
                }
                else b.RaiseEvent(new Avalonia.Interactivity.RoutedEventArgs(Button.ClickEvent));
                break;
            case ComboBox c: c.IsDropDownOpen = !c.IsDropDownOpen; break;
        }
    }

    /// <summary>
    /// Settings: Up/Down pick a category on the left; A enters the category's options;
    /// B goes back to the left menu; B on the left menu closes Settings.
    /// </summary>
    private bool HandleSettingsKey(MainViewModel vm, Key key, bool inTextInput, bool controller = false)
    {
        var sv = vm.SettingsVm;
        if (key == Key.Y && (controller || !inTextInput))
        {
            sv.SaveCommand.Execute(null);
            return true;
        }
        if (sv.IsXboxSettingsTheme && !sv.IsXboxSettingsDetailOpen)
        {
            _settingsInContent = false;
            return HandleXboxSettingsOverview(vm, key);
        }
        if (sv.IsXboxSettingsTheme && sv.IsXboxSettingsDetailOpen && !_settingsInContent)
        {
            _settingsInContent = EnterSettingsContent();
            if (!_settingsInContent && key is Key.Escape or Key.BrowserBack or Key.Left)
            {
                sv.CloseXboxSettingsSectionCommand.Execute(null);
                Dispatcher.UIThread.Post(() => FocusXboxSettingsControl("xbox-tile"), DispatcherPriority.Background);
                return true;
            }
        }
        if (!_settingsInContent && FocusManager?.GetFocusedElement() is Control clicked && IsSettingsContentControl(clicked))
            _settingsInContent = true;
        if (!_settingsInContent)
        {
            switch (key)
            {
                case Key.Up:
                case Key.Down:
                {
                    int idx = Array.IndexOf(_settingsSections, sv.SelectedSection);
                    idx = Math.Clamp((idx < 0 ? 0 : idx) + (key == Key.Up ? -1 : 1), 0, _settingsSections.Length - 1);
                    sv.SelectSectionCommand.Execute(_settingsSections[idx]);
                    FocusSettingsCategory();
                    return true;
                }
                case Key.Enter:
                case Key.Right:
                    _settingsInContent = EnterSettingsContent();
                    return true;
                case Key.Escape:
                case Key.BrowserBack:
                    vm.NavigateCommand.Execute("dashboard");
                    return true;
            }
            return false;
        }

        if (inTextInput && key != Key.Escape && key != Key.BrowserBack) return false;

        if (controller && key == Key.Enter && FocusManager?.GetFocusedElement() is TextBox textBox && !textBox.IsReadOnly)
        {
            sv.SettingsKeyboard.IsMasked = textBox.PasswordChar != '\0';
            sv.SettingsKeyboard.Open(textBox.Text ?? "", "Edit setting",
                text => textBox.SetCurrentValue(TextBox.TextProperty, text));
            return true;
        }

        // A ComboBox with an open drop-down handles its own keys.
        if (FocusManager?.GetFocusedElement() is ComboBox { IsDropDownOpen: true } && key != Key.Escape)
            return false;

        // Console-style value changes: Left/Right flip a switch or step a drop-down; LB/RB switch category.
        var focused = FocusManager?.GetFocusedElement();
        if (key is Key.Left or Key.Right)
        {
            bool right = key == Key.Right;
            if (focused is ToggleSwitch toggle)
            {
                toggle.SetCurrentValue(ToggleSwitch.IsCheckedProperty, right);
                return true;
            }
            if (focused is ToggleButton tb && tb is not RadioButton)
            {
                if ((tb.IsChecked ?? false) != right) { tb.SetCurrentValue(ToggleButton.IsCheckedProperty, right); return true; }
                if (right) return true;
            }
            else if (focused is ComboBox cb && !cb.IsDropDownOpen && cb.ItemCount > 0)
            {
                int next = cb.SelectedIndex + (right ? 1 : -1);
                if (next >= 0 && next < cb.ItemCount) { cb.SelectedIndex = next; return true; }
                if (right) return true;
            }
            else if (controller && focused is Slider slider)
            {
                slider.SetCurrentValue(Slider.ValueProperty, Math.Clamp(slider.Value + (right ? slider.SmallChange : -slider.SmallChange),
                    slider.Minimum, slider.Maximum));
                return true;
            }
        }
        if (key is Key.PageUp or Key.PageDown)
        {
            int i = Array.IndexOf(_settingsSections, sv.SelectedSection);
            i = Math.Clamp((i < 0 ? 0 : i) + (key == Key.PageUp ? -1 : 1), 0, _settingsSections.Length - 1);
            sv.SelectSectionCommand.Execute(_settingsSections[i]);
            Avalonia.Threading.Dispatcher.UIThread.Post(() => _settingsInContent = EnterSettingsContent(), Avalonia.Threading.DispatcherPriority.Background);
            return true;
        }

        switch (key)
        {
            case Key.Up:
            case Key.Down:
            {
                var items = FindSettingsView()?.GetVisualDescendants().OfType<Control>()
                                .Where(IsSettingsContentControl).ToList();
                if (items == null || items.Count == 0) return true;
                int cur = items.IndexOf(FocusManager?.GetFocusedElement() as Control ?? items[0]);
                if (cur < 0)
                {
                    items[0].Focus(NavigationMethod.Directional);
                    items[0].BringIntoView();
                    return true;
                }
                int nxt = Math.Clamp((cur < 0 ? 0 : cur) + (key == Key.Up ? -1 : 1), 0, items.Count - 1);
                items[nxt].Focus(NavigationMethod.Directional);
                items[nxt].BringIntoView();
                return true;
            }
            case Key.Enter:
                ActivateSettingsFocused();
                return true;
            case Key.Left when FocusManager?.GetFocusedElement() is not (Slider or ComboBox):
            case Key.Escape:
            case Key.BrowserBack:
                _settingsInContent = false;
                if (sv.IsXboxSettingsTheme)
                {
                    sv.CloseXboxSettingsSectionCommand.Execute(null);
                    Dispatcher.UIThread.Post(() => FocusXboxSettingsControl("xbox-tile"), DispatcherPriority.Background);
                }
                else FocusSettingsCategory();
                return true;
        }
        return false;
    }

    private void FocusXboxSettingsControl(string cssClass)
    {
        var buttons = FindSettingsView()?.GetVisualDescendants().OfType<Button>()
            .Where(b => b.Classes.Contains(cssClass) && b.IsEffectivelyVisible && b.IsEffectivelyEnabled).ToList();
        var target = cssClass == "xbox-group" ? buttons?.FirstOrDefault(b => b.Classes.Contains("active")) : buttons?.FirstOrDefault();
        target?.Focus(NavigationMethod.Directional);
        target?.BringIntoView();
    }

    private bool HandleXboxSettingsOverview(MainViewModel vm, Key key)
    {
        var settings = vm.SettingsVm;
        var focused = FocusManager?.GetFocusedElement() as Button;
        bool onTile = focused?.Classes.Contains("xbox-tile") == true && focused.IsEffectivelyVisible;
        if (key is Key.Escape or Key.BrowserBack)
        {
            if (onTile) FocusXboxSettingsControl("xbox-group");
            else vm.NavigateCommand.Execute("dashboard");
            return true;
        }
        if (!onTile)
        {
            if (key is Key.Up or Key.Down or Key.PageUp or Key.PageDown)
            {
                var groups = settings.XboxSettingsGroups;
                int index = groups.ToList().IndexOf(settings.XboxSettingsGroup);
                index = Math.Clamp(index + (key is Key.Up or Key.PageUp ? -1 : 1), 0, groups.Count - 1);
                settings.SelectXboxSettingsGroupCommand.Execute(groups[index]);
                FocusXboxSettingsControl("xbox-group");
                return true;
            }
            if (key is Key.Enter or Key.Right)
            {
                FocusXboxSettingsControl("xbox-tile");
                return true;
            }
            return false;
        }

        if (key == Key.Enter)
        {
            ActivateSettingsFocused();
            Dispatcher.UIThread.Post(() => _settingsInContent = EnterSettingsContent(), DispatcherPriority.Background);
            return true;
        }
        if (key is not (Key.Up or Key.Down or Key.Left or Key.Right)) return false;
        var view = FindSettingsView();
        if (view == null || focused == null) return true;
        var transform = focused.TransformToVisual(view);
        if (transform == null) return true;
        var origin = new Avalonia.Rect(focused.Bounds.Size).TransformToAABB(transform.Value).Center;
        Button? best = null;
        double score = double.MaxValue;
        foreach (var button in view.GetVisualDescendants().OfType<Button>()
                     .Where(b => b != focused && b.Classes.Contains("xbox-tile") && b.IsEffectivelyVisible && b.IsEffectivelyEnabled))
        {
            var matrix = button.TransformToVisual(view);
            if (matrix == null) continue;
            var center = new Avalonia.Rect(button.Bounds.Size).TransformToAABB(matrix.Value).Center;
            double dx = center.X - origin.X, dy = center.Y - origin.Y;
            double primary = key switch { Key.Left => -dx, Key.Right => dx, Key.Up => -dy, _ => dy };
            double cross = key is Key.Left or Key.Right ? Math.Abs(dy) : Math.Abs(dx);
            if (primary <= 1) continue;
            double candidate = primary + cross * 3;
            if (candidate < score) { score = candidate; best = button; }
        }
        if (best != null) { best.Focus(NavigationMethod.Directional); best.BringIntoView(); }
        else if (key == Key.Left) FocusXboxSettingsControl("xbox-group");
        return true;
    }

    /// <summary>
    /// Games-library controller/keyboard handling shared by both input paths.
    /// Returns true when the key was consumed. Up/Down move a row, Left/Right move a card,
    /// X opens the filter box, Y opens the on-screen keyboard, B closes either overlay.
    /// </summary>
    private bool HandleMediaKey(MainViewModel vm, Key key)
    {
        if (IsTextInputFocused()) return false;
        var media = vm.MediaVm;
        string name = key switch
        {
            Key.Left => "Left", Key.Right => "Right", Key.Up => "Up", Key.Down => "Down",
            Key.Enter => "Enter", Key.X => "X", Key.Y => "Y", Key.Escape or Key.BrowserBack => "Escape",
            Key.PageUp => "LB", Key.PageDown => "RB", Key.Apps => "Menu",
            _ => "",
        };
        // The options menu sits above the full-screen player and takes keys first.
        if ((media.IsMusicMenuOpen || media.MusicKeyboard.IsOpen) && media.HandleMusicOverlayKey(name)) return true;
        // Video player, full-screen music player and the info page take every key while open.
        if (media.IsVlcFullView || media.IsNowPlayingFullScreen) { media.HandlePlayerKey(name); return true; }
        if (media.IsDetailOpen) { media.HandleDetailKey(name); return true; }
        if (media.HandleMusicOverlayKey(name)) return true;
        if (key == Key.Y) { media.SearchMediaFocus(); return true; }
        if (key == Key.Apps) { media.OpenOptionsMenu(); return true; }
        if (key is Key.Escape or Key.BrowserBack)
        {
            if (!media.MusicBack()) vm.NavigateCommand.Execute("dashboard");
            return true;
        }
        switch (key)
        {
            case Key.Left:
                if (!vm.MediaVm.MoveMediaFocus(-1, 0)) OpenNavWithCurrentHighlight(vm);
                return true;
            case Key.Right: vm.MediaVm.MoveMediaFocus(1, 0); return true;
            case Key.Up:    vm.MediaVm.MoveMediaFocus(0, -1); return true;
            case Key.Down:  vm.MediaVm.MoveMediaFocus(0, 1); return true;
            case Key.Enter: vm.MediaVm.ActivateMediaFocus(); return true;
            case Key.X:     vm.MediaVm.FilterMediaFocus(); return true;
        }
        return false;
    }

    private static bool HandleFirstRunKey(MainViewModel vm, Key key)
    {
        string name = key switch
        {
            Key.Enter => "A", Key.Escape or Key.BrowserBack => "B", Key.X => "X", Key.Y => "Y",
            Key.Left => "Left", Key.Right => "Right", Key.Up => "Up", Key.Down => "Down",
            _ => "",
        };
        return name.Length > 0 && vm.FirstRunVm.HandleKey(name);
    }

    private static bool HandleLoginKey(MainViewModel vm, Key key)
    {
        string name = key switch
        {
            Key.Left => "Left", Key.Right => "Right", Key.Up => "Up", Key.Down => "Down",
            Key.Enter => "A", Key.X => "X", Key.Y => "Y", Key.Escape or Key.BrowserBack => "B",
            _ => "",
        };
        if (name.Length == 0) return vm.LoginVm.Keyboard.IsOpen;
        return vm.LoginVm.HandleKey(name);
    }

    private static bool HandleSocialKey(MainViewModel vm, Key key)
    {
        string name = key switch
        {
            Key.Left => "Left", Key.Right => "Right", Key.Up => "Up", Key.Down => "Down",
            Key.Enter => "A", Key.X => "X", Key.Y => "Y", Key.Apps => "Start", Key.Escape or Key.BrowserBack => "B",
            _ => "",
        };
        bool friends = vm.IsFriends;
        bool overlayOpen = friends
            ? vm.FriendsVm.Keyboard.IsOpen || vm.FriendsVm.ShowConversation
            : vm.InboxVm.Keyboard.IsOpen || vm.InboxVm.ShowConversation;
        if (name.Length == 0) return overlayOpen;
        // Left/Right and B (with nothing open) fall through to global navigation.
        if (!overlayOpen && name is "Left" or "Right" or "B") return false;
        return friends ? vm.FriendsVm.HandleKey(name) : vm.InboxVm.HandleKey(name);
    }

    private static bool HandleDownloadsKey(MainViewModel vm, Key key)
    {
        string name = key switch
        {
            Key.Left => "Left", Key.Right => "Right", Key.Up => "Up", Key.Down => "Down",
            Key.Enter => "A", Key.X => "X", Key.Y => "Y", Key.Escape or Key.BrowserBack => "B",
            _ => "",
        };
        var dl = vm.DownloadsVm;
        if (name.Length == 0) return dl.Keyboard.IsOpen || dl.IsPromptOpen;
        // Left on the list opens the nav menu (handled globally), everything else is consumed by the page.
        if (!dl.Keyboard.IsOpen && !dl.IsPromptOpen && name is "Left" or "Right" or "B") return false;
        return dl.HandleKey(name);
    }

    private static bool HandleLibraryKey(MainViewModel vm, Key key, bool inSearch)
    {
        var lib = vm.LibraryVm;

        if (lib.IsKeyboardOpen)
        {
            switch (key)
            {
                case Key.Up:     lib.MoveKeyboard(-1, 0); break;
                case Key.Down:   lib.MoveKeyboard(1, 0);  break;
                case Key.Left:   lib.MoveKeyboard(0, -1); break;
                case Key.Right:  lib.MoveKeyboard(0, 1);  break;
                case Key.Enter:  lib.PressKeyboardKey();  break;
                case Key.X:      lib.BackspaceSearch();   break;
                case Key.Y:
                case Key.Escape:
                case Key.BrowserBack: lib.CloseKeyboard(); break;
                default: return true; // swallow everything else while open
            }
            return true;
        }

        if (lib.IsFilterMenuOpen)
        {
            switch (key)
            {
                case Key.Up:    lib.MoveFilterMenu(-1); break;
                case Key.Down:  lib.MoveFilterMenu(1);  break;
                case Key.Enter: lib.ApplyFilterMenuSelection(); break;
                case Key.X:
                case Key.F6:
                case Key.Escape:
                case Key.BrowserBack: lib.CloseFilterMenu(); break;
                default: return true;
            }
            return true;
        }

        if (inSearch) return false;
        if (lib.HandleShelfKey(key)) return true;

        switch (key)
        {
            case Key.Y:        lib.OpenKeyboard();           return true;
            case Key.F6:       lib.OpenFilterMenu();         return true;
            case Key.X:        lib.PlayFocusedGame();        return true;
            case Key.Apps:     lib.MenuFocusedGame();        return true;
            case Key.Left:
                // Wii Games page: Left off the first column slides back to the Wii dashboard
                if (lib.IsWiiGamesLib && (lib.FocusedGameIndex < 0 ||
                    lib.FocusedGameIndex % Math.Max(1, lib.ColumnsProvider?.Invoke() ?? 1) == 0))
                { vm.NavigateCommand.Execute("dashboard"); return true; }
                if (lib.IsXbOneGamesLib && (lib.FocusedGameIndex < 0 ||
                    lib.FocusedGameIndex % Math.Max(1, lib.ColumnsProvider?.Invoke() ?? 1) == 0))
                { lib.OpenFilterMenu(); return true; }
                lib.MoveGameFocus(-1);
                return true;
            case Key.Right:    lib.MoveGameFocus(1);         return true;
            case Key.Up:       lib.MoveGameFocusRow(-1);     return true;
            case Key.Down:     lib.MoveGameFocusRow(1);      return true;
            case Key.Enter:    lib.ActivateFocusedGame();    return true;
            case Key.PageUp:   lib.CycleInstallFilter(-1);   return true;
            case Key.PageDown: lib.CycleInstallFilter(1);    return true;
            case Key.Escape:
            case Key.BrowserBack: vm.NavigateCommand.Execute("dashboard"); return true;
        }
        return false;
    }

    /// <summary>
    /// Store / App Store controller handling shared by both input paths.
    /// D-pad moves the highlighted card, A opens it, X opens the filter menu,
    /// Y opens the on-screen keyboard, B closes either overlay, LB/RB switch tabs.
    /// </summary>
    private static bool HandleStoreKey(MainViewModel vm, Key key, bool inSearch)
    {
        var st = vm.StoreVm;

        if (st.IsKeyboardOpen)
        {
            switch (key)
            {
                case Key.Up:     st.MoveKeyboard(-1, 0); break;
                case Key.Down:   st.MoveKeyboard(1, 0);  break;
                case Key.Left:   st.MoveKeyboard(0, -1); break;
                case Key.Right:  st.MoveKeyboard(0, 1);  break;
                case Key.Enter:  st.PressKeyboardKey();  break;
                case Key.X:      st.BackspaceSearch();   break;
                case Key.Y:
                case Key.Escape:
                case Key.BrowserBack: st.CloseKeyboard(); break;
                default: return true;
            }
            return true;
        }

        if (st.IsFilterMenuOpen)
        {
            switch (key)
            {
                case Key.Up:    st.MoveFilterMenu(-1); break;
                case Key.Down:  st.MoveFilterMenu(1);  break;
                case Key.Enter: st.ApplyFilterMenuSelection(); break;
                case Key.X:
                case Key.Escape:
                case Key.BrowserBack: st.CloseFilterMenu(); break;
                default: return true;
            }
            return true;
        }

        if (inSearch) return false;

        switch (key)
        {
            case Key.Y:        st.OpenKeyboard();       return true;
            case Key.X:        st.OpenFilterMenu();     return true;
            case Key.Left:     st.MoveFocus(-1);        return true;
            case Key.Right:    st.MoveFocus(1);         return true;
            case Key.Up:       st.MoveFocusRow(-1);     return true;
            case Key.Down:     st.MoveFocusRow(1);      return true;
            case Key.Enter:    st.ActivateFocused();    return true;
            case Key.PageUp:
            case Key.PageDown: st.CycleTab();           return true;
        }
        return false;
    }

    /// <summary>Wii / Switch game card controller + keyboard handling. Returns true when consumed.</summary>
    private static bool HandleGameCardKey(MainViewModel vm, Key key)
    {
        switch (key)
        {
            case Key.Left:  vm.GameCardMove(-1, 0); break;
            case Key.Right: vm.GameCardMove(1, 0);  break;
            case Key.Up:    vm.GameCardMove(0, -1); break;
            case Key.Down:  vm.GameCardMove(0, 1);  break;
            case Key.Enter: vm.GameCardActivateFocused(); break;
            case Key.X:     vm.GameCardPlayCommand.Execute(null); break;
            case Key.Escape:
            case Key.BrowserBack:
            case Key.Y:     vm.GameCardBack(); break;
            default: return false;
        }
        return true;
    }

    /// <summary>Wii Menu controller/keyboard handling shared by both input paths. Returns true when consumed.</summary>
    private bool HandleWiiDashboardKey(MainViewModel vm, Key key)
    {
        switch (key)
        {
            case Key.Left:
                if (!vm.DashboardVm.MoveWiiFocus(-1, 0)) OpenNavWithCurrentHighlight(vm);
                return true;
            case Key.Right: vm.DashboardVm.MoveWiiFocus(1, 0);  return true;
            case Key.Up:    vm.DashboardVm.MoveWiiFocus(0, -1); return true;
            case Key.Down:
                if (vm.DashboardVm.IsWiiOnLastRow) OpenNavWithCurrentHighlight(vm);
                else vm.DashboardVm.MoveWiiFocus(0, 1);
                return true;
            case Key.Enter: vm.DashboardVm.OpenWiiFocused();    return true;
            case Key.X:     vm.DashboardVm.PlayWiiFocused();    return true;
        }
        return false;
    }

    /// <summary>Returns true when a TextBox or similar input control has keyboard focus.</summary>
    private bool IsTextInputFocused()
    {
        var focused = FocusManager?.GetFocusedElement();
        return focused is TextBox or NumericUpDown;
    }

    // Music is reachable from the nav menu but is skipped by the LB / RB page cycle.
    private static readonly string[] _navPages =
        ["dashboard", "library", "store", "friends", "inbox", "profile", "settings", "media", "browser", "downloads"];

    private static void NavigatePrev(MainViewModel vm)
    {
        int idx = System.Array.IndexOf(_navPages, vm.ActivePage);
        if (idx > 0)
            vm.NavigateCommand.Execute(_navPages[idx - 1]);
    }

    private static void NavigateNext(MainViewModel vm)
    {
        int idx = System.Array.IndexOf(_navPages, vm.ActivePage);
        if (idx >= 0 && idx < _navPages.Length - 1)
            vm.NavigateCommand.Execute(_navPages[idx + 1]);
    }

    private void RefreshGlobalHotkeyPolling()
    {
        if (OperatingSystem.IsWindows() && _boundVm?.SettingsVm.EnableGlobalQuickMenuHotkey == true)
        {
            if (!_globalHotkeyPoller.IsEnabled)
                _globalHotkeyPoller.Start();
        }
        else
        {
            _globalHotkeyPoller.Stop();
            _globalHotkeyLatched = false;
        }
    }

    private void OnGlobalHotkeyTick(object? sender, EventArgs e)
    {
        if (!OperatingSystem.IsWindows() || _boundVm == null || !_boundVm.SettingsVm.EnableGlobalQuickMenuHotkey)
            return;

        bool ctrlDown  = (GameLauncher.Services.NativeMethods.GetAsyncKeyState(GameLauncher.Services.NativeMethods.VK_LCONTROL) & 0x8000) != 0;
        bool shiftDown = (GameLauncher.Services.NativeMethods.GetAsyncKeyState(GameLauncher.Services.NativeMethods.VK_LSHIFT)   & 0x8000) != 0;
        bool bothDown  = ctrlDown && shiftDown;

        if (bothDown && !_globalHotkeyLatched)
        {
            _globalHotkeyLatched = true;
            OpenGlobalQuickMenu();
        }
        else if (!bothDown)
        {
            _globalHotkeyLatched = false;
        }

        ForwardOverlayQuickMenuKeys();
    }

    private void ForwardOverlayQuickMenuKeys()
    {
        if (!OperatingSystem.IsWindows() || _boundVm == null || _quickMenuWindow?.IsVisible != true)
        {
            ResetOverlayKeyLatches();
            return;
        }

        var vm = _boundVm.QuickMenuVm;
        HandleOverlayKeyState(Services.NativeMethods.VK_LEFT, ref _overlayLeftLatched, () =>
        {
            if (vm.IsXb360Theme) vm.MoveXb360Blade(-1);
            else vm.MoveHubSelection(-1);
        });
        HandleOverlayKeyState(Services.NativeMethods.VK_RIGHT, ref _overlayRightLatched, () =>
        {
            if (vm.IsXb360Theme) vm.MoveXb360Blade(1);
            else vm.MoveHubSelection(1);
        });
        HandleOverlayKeyState(Services.NativeMethods.VK_UP, ref _overlayUpLatched, () =>
        {
            if (vm.IsXb360Theme) vm.MoveXb360CenterItem(-1);
            else vm.MoveHubItem(-1);
        });
        HandleOverlayKeyState(Services.NativeMethods.VK_DOWN, ref _overlayDownLatched, () =>
        {
            if (vm.IsXb360Theme) vm.MoveXb360CenterItem(1);
            else vm.MoveHubItem(1);
        });
        HandleOverlayKeyState(Services.NativeMethods.VK_RETURN, ref _overlayEnterLatched, vm.ActivateSelectedHub);
        HandleOverlayKeyState(Services.NativeMethods.VK_SPACE, ref _overlaySpaceLatched, vm.ActivateSelectedHub);
        HandleOverlayKeyState(Services.NativeMethods.VK_ESCAPE, ref _overlayEscapeLatched, () =>
        {
            if (!vm.HandleBackNavigation())
                vm.DismissCommand.Execute(null);
        });
        // LB (PageUp) / RB (PageDown) — tab navigation within the overlay
        const int VK_PRIOR = 0x21; // PageUp
        const int VK_NEXT  = 0x22; // PageDown
        HandleOverlayKeyState(VK_PRIOR, ref _overlayLbLatched, () =>
        {
            if (vm.IsXb360Theme) vm.MoveXb360Blade(-1);
            else vm.MoveHubSelection(-1);
        });
        HandleOverlayKeyState(VK_NEXT, ref _overlayRbLatched, () =>
        {
            if (vm.IsXb360Theme) vm.MoveXb360Blade(1);
            else vm.MoveHubSelection(1);
        });
    }

    private static void HandleOverlayKeyState(int virtualKey, ref bool latched, Action onPressed)
    {
        bool isDown = (Services.NativeMethods.GetAsyncKeyState(virtualKey) & 0x8000) != 0;
        if (isDown)
        {
            if (!latched)
            {
                latched = true;
                onPressed();
            }
        }
        else
        {
            latched = false;
        }
    }

    private void ResetOverlayKeyLatches()
    {
        _overlayUpLatched = false;
        _overlayDownLatched = false;
        _overlayLeftLatched = false;
        _overlayRightLatched = false;
        _overlayEnterLatched = false;
        _overlaySpaceLatched = false;
        _overlayEscapeLatched = false;
        _overlayLbLatched = false;
        _overlayRbLatched = false;
    }

    /// <summary>
    /// Opens the Quick Menu overlay without restoring or focusing the main launcher window.
    /// When a game is running and the launcher is minimised, shows a separate always-on-top
    /// borderless window positioned at the right edge of the screen — matching the Steam /
    /// NVIDIA overlay pattern for borderless-windowed apps and games.
    /// When the launcher is already in the foreground (no game running), toggles the
    /// inline quick menu panel instead.
    /// </summary>
    private void OpenGlobalQuickMenu()
    {
        if (_boundVm == null) return;

        bool gameIsRunning = _boundVm.DetailVm.IsGameRunning;
        bool launcherMinimized = WindowState == WindowState.Minimized;
        bool launcherUnfocused = !IsActive;

        // If a game is running, the launcher is minimized, or the launcher is unfocused,
        // use the separate overlay window so we never steal focus from another app.
        if (gameIsRunning || launcherMinimized || launcherUnfocused)
        {
            _boundVm.QuickMenuVm.Refresh(
                currentUsername:     _boundVm.ProfileVm.Username,
                currentGameTitle:     _boundVm.DetailVm.IsGameRunning ? _boundVm.DetailVm.Title : null,
                currentGamePlatform:  _boundVm.DetailVm.IsGameRunning ? _boundVm.DetailVm.Platform : null,
                sessionStartedAt:     _boundVm.DetailVm.IsGameRunning
                    ? Services.PlaytimeService.GetActiveSessionStart(_boundVm.DetailVm.Platform, _boundVm.DetailVm.Title)
                      ?? Services.PlaytimeService.GetAnyActiveSessionStart()
                    : null,
                onlineFriends:        _boundVm.FriendsVm.OnlineFriends
                    .Select(f => new FriendPresenceVm
                    {
                        Username = f.Username,
                        CurrentGame = f.CurrentGame ?? "",
                        Status = f.Status
                    })
                    .ToList(),
                allFriends:           _boundVm.FriendsVm.OnlineFriends
                    .Concat(_boundVm.FriendsVm.OfflineFriends)
                    .Select(f => new FriendPresenceVm
                    {
                        Username = f.Username,
                        CurrentGame = f.CurrentGame ?? "",
                        Status = f.Status
                    })
                    .ToList(),
                unreadCount:          _boundVm.InboxVm.PendingInvites.Count + _boundVm.InboxVm.Conversations.Count,
                lastMessage:          _boundVm.InboxVm.Conversations
                    .OrderByDescending(c => c.LastMessageAt)
                    .Select(c => c.LastMessage)
                    .FirstOrDefault(),
                unlockedAchievements: _boundVm.DetailVm.HasAchievements ? _boundVm.DetailVm.Achievements.Count(a => a.IsUnlocked) : 0,
                totalAchievements:    _boundVm.DetailVm.HasAchievements ? _boundVm.DetailVm.Achievements.Count : 0,
                achievements:         _boundVm.DetailVm.Achievements,
                recentGames:          _boundVm.DashboardVm.Ps5RecentGames.ToList(),
                activePageKey:        _boundVm.ActivePage,
                pendingDownloadCount: _boundVm.LibraryVm.ReadyToInstall.Count,
                quickMenuTheme:       _boundVm.SettingsVm.QuickMenuTheme);

            if (_quickMenuWindow == null)
            {
                _quickMenuWindow = new QuickMenuWindow { DataContext = _boundVm.QuickMenuVm };
                // Wire dismiss so closing the overlay window is reflected in the VM
                _boundVm.QuickMenuVm.OnDismiss = () =>
                {
                    Dispatcher.UIThread.Post(() =>
                    {
                        _boundVm.ShowQuickMenu = false;
                        _quickMenuWindow?.Hide();
                    });
                };
            }

            if (_quickMenuWindow.IsVisible)
            {
                _quickMenuWindow.Hide();
                _boundVm.ShowQuickMenu = false;
            }
            else
            {
                bool activateOverlay = _boundVm.SettingsVm.CompatibilityOverlayMode;
                _quickMenuWindow.ShowOverGame(activateOverlay);
            }
            return;
        }

        // Launcher is in the foreground — the inline quick menu is toggled by
        // OnKeyDown (which fires synchronously on the key press and is always
        // processed before the 150 ms poller tick).  Calling ToggleQuickMenu()
        // here as well would create a second toggle within 150 ms that immediately
        // closes the menu the user just opened, causing the open/close glitch.
    }

    private void OnMainViewModelPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (_boundVm != null && e.PropertyName == nameof(MainViewModel.ActivePage))
            this.FindControl<ScrollViewer>("PageScroller")?.ScrollToHome();

        if (_boundVm != null && e.PropertyName == nameof(MainViewModel.ShowDetailPage))
        {
            if (_boundVm.ShowDetailPage)
                DetailHost?.ScrollToTop();
            OnShowDetailChanged(_boundVm.ShowDetailPage);
            return;
        }

        if (_boundVm == null || e.PropertyName != nameof(MainViewModel.ShowQuickMenu))
            return;

        // When the inline quick menu is dismissed, also hide the overlay window if visible.
        if (!_boundVm.ShowQuickMenu)
            _quickMenuWindow?.Hide();
    }

    // ── Game detail navigation ────────────────────────────────────────────────

    private GameDetailView? DetailHost => this.FindControl<GameDetailView>("GameDetailHost");

    private int _detailFocusToken;

    /// <summary>Highlights Play when the detail page opens; clears stale focus when it closes.</summary>
    private void OnShowDetailChanged(bool show)
    {
        int token = ++_detailFocusToken;
        if (!show)
        {
            FocusManager?.ClearFocus();
            return;
        }

        // Detail data (installed state etc.) can arrive a moment after the page opens,
        // so retry until the user moves the highlight themselves.
        void TryFocus()
        {
            if (token != _detailFocusToken || _boundVm?.ShowDetailPage != true) return;
            var focused = FocusManager?.GetFocusedElement() as Control;
            if (focused == null || !(DetailHost?.IsVisualAncestorOf(focused) ?? false) || _detailAutoFocused == focused)
            {
                DetailHost?.FocusDefault();
                _detailAutoFocused = FocusManager?.GetFocusedElement() as Control;
            }
        }
        _detailAutoFocused = null;
        Dispatcher.UIThread.Post(TryFocus, DispatcherPriority.Background);
        DispatcherTimer.RunOnce(TryFocus, TimeSpan.FromMilliseconds(350));
        DispatcherTimer.RunOnce(TryFocus, TimeSpan.FromMilliseconds(1200));
    }

    private Control? _detailAutoFocused;

    // ── XInput controller support ─────────────────────────────────────────────

    /// <summary>
    /// Wires XInput button callbacks once, mapping each controller button to the
    /// same navigation actions that the keyboard path uses.
    /// Console button mapping:
    ///   D-pad / left stick / right stick → directional navigation (Up / Down / Left / Right)
    ///   A (cross)          → confirm / select   (Enter)
    ///   B (circle)         → back / cancel      (Escape)
    ///   X (square)         → secondary action   (X key — open game detail)
    ///   Y (triangle)       → tertiary action    (Y key — play focused item)
    ///   Back / Select      → back / cancel      (Escape)
    ///   LB / L1            → previous page      (PageUp)
    ///   RB / R1            → next page          (PageDown)
    ///   LT / L2            → rewind while the media player is open (never page-switches)
    ///   RT / R2            → fast-forward while the media player is open (never page-switches)
    ///   Guide / Home / Xbox → toggle Quick Menu (≡ Left Ctrl + Left Shift)
    ///   Share              → screenshot via Win+Alt+PrintScreen
    /// </summary>
    private void WireXInputCallbacks()
    {
        _xinput.OnUp      = () => HandleControllerKey(Key.Up);
        _xinput.OnDown    = () => HandleControllerKey(Key.Down);
        _xinput.OnLeft    = () => HandleControllerKey(Key.Left);
        _xinput.OnRight   = () => HandleControllerKey(Key.Right);
        _xinput.OnButtonA = () => HandleControllerKey(Key.Enter);
        _xinput.OnButtonB = () => HandleControllerKey(Key.Escape);
        _xinput.OnButtonX = () => HandleControllerKey(Key.X);
        _xinput.OnButtonY = () => HandleControllerKey(Key.Y);
        _xinput.OnBack    = () => HandleControllerKey(Key.Escape);
        _xinput.OnLb      = () => HandleControllerKey(Key.PageUp);
        _xinput.OnRb      = () => HandleControllerKey(Key.PageDown);
        _xinput.OnRightStickClick = () => HandleControllerKey(Key.F6);
        // Triggers never switch pages; they only rewind / fast-forward while a video or music player is open.
        _xinput.OnLt      = () => Avalonia.Threading.Dispatcher.UIThread.Post(() => _boundVm?.MediaVm.TransportJump(-1));
        _xinput.OnRt      = () => Avalonia.Threading.Dispatcher.UIThread.Post(() => _boundVm?.MediaVm.TransportJump(1));

        // Right stick = volume while a music or video player is open.
        _xinput.CaptureRightStick = () => _boundVm is { IsMediaOrMusic: true, ShowQuickMenu: false } vm && vm.MediaVm.IsVolumeStickActive;
        _xinput.OnRightStickY = tilt => { if (tilt != 0) Avalonia.Threading.Dispatcher.UIThread.Post(() => _boundVm?.MediaVm.AdjustVolume((int)Math.Round(tilt * 6))); };

        // Start opens the media options menu (rate / playlist / queue) while on a media page.
        _xinput.OnStart = () => Avalonia.Threading.Dispatcher.UIThread.Post(() =>
        {
            if (_boundVm is { ShowQuickMenu: false }) HandleControllerKey(Key.Apps);
        });

        // While another app is on top, Game OS ignores the controller entirely except Start + Select,
        // which brings up the quick guide menu. Once the guide menu is showing, input works as normal.
        _xinput.IsBlocked = () =>
        {
            if (_boundVm == null) return false;
            if (_boundVm.DetailVm.IsGameRunning) return false; // game input is handled by the profile injector
            if (_quickMenuWindow?.IsVisible == true || _boundVm.ShowQuickMenu) return false;
            if (_boundVm.BrowserVm.IsActive) return true; // the browser reads the pad itself
            return WindowState == WindowState.Minimized || !IsActive;
        };

        void ToggleQuickMenuFromPad()
        {
            if (_boundVm == null) return;
            if (_quickMenuWindow?.IsVisible == true) { _quickMenuWindow.Hide(); return; }
            bool otherAppOnTop = _boundVm.DetailVm.IsGameRunning || WindowState == WindowState.Minimized || !IsActive;
            if (otherAppOnTop) OpenGlobalQuickMenu();
            else _boundVm.ToggleQuickMenu();
        }
        _xinput.OnStartSelect = ToggleQuickMenuFromPad;

        // Guide toggles the quick menu from anywhere (also over a running game, split screen included).
        _xinput.OnGuide = ToggleQuickMenuFromPad;
        // Holding Guide: the guide opens on its power menu (power options + split-screen controls).
        _xinput.OnGuideHold = () =>
        {
            if (_boundVm == null) return;
            if (_quickMenuWindow?.IsVisible != true && !_boundVm.ShowQuickMenu) ToggleQuickMenuFromPad();
            Avalonia.Threading.Dispatcher.UIThread.Post(() => _boundVm.QuickMenuVm.ShowPowerMenu());
        };

        // Share (Back + Y): tap = screenshot, hold = start / stop recording, saved to the game's Media folder.
        string SharePlatform() => _boundVm?.DetailVm is { IsGameRunning: true } d1 && !string.IsNullOrWhiteSpace(d1.RunningPlatform) ? d1.RunningPlatform : "PC";
        string ShareTitle() => _boundVm?.DetailVm is { IsGameRunning: true } d2 && !string.IsNullOrWhiteSpace(d2.RunningTitle) ? d2.RunningTitle : "Desktop";
        _xinput.OnShare = () =>
        {
            if (!OperatingSystem.IsWindows()) return;
            GameLauncher.Services.CaptureService.TakeScreenshot(SharePlatform(), ShareTitle());
        };
        _xinput.OnShareHold = () =>
        {
            if (!OperatingSystem.IsWindows()) return;
            if (GameLauncher.Services.CaptureService.IsRecording) GameLauncher.Services.CaptureService.StopRecording();
            else GameLauncher.Services.CaptureService.StartRecording(SharePlatform(), ShareTitle());
        };
    }

    /// <summary>
    /// Called every 150 ms by the XInput poller; delegates to
    /// <see cref="XInputService.Poll"/> which fires the wired callbacks.
    /// Also refreshes the active controller profile for injection whenever the
    /// running game changes.
    /// </summary>
    private void OnXInputTick(object? sender, EventArgs e)
    {
        if (!OperatingSystem.IsWindows() || _boundVm == null) return;

        // Keep the injector's active profile in sync with the running game.
        if (_boundVm.DetailVm.IsGameRunning)
        {
            var profile = _boundVm.DetailVm.ActiveControllerProfile
                          ?? GameLauncher.Services.ControllerProfileService.GetAssignedProfile(_xinput.ConnectedIndex);
            _controllerInjector.SetProfile(profile);
        }
        else
        {
            _controllerInjector.SetProfile(null);
        }

        _xinput.Poll();
    }

    /// <summary>
    /// Handles a virtual key dispatched from the XInput controller, applying
    /// the same navigation logic as the keyboard handler but without requiring
    /// a focused window (works even when the launcher is behind a game).
    ///
    /// When a game is running and the Quick Menu is not open, all directional
    /// and action inputs are forwarded to the game via the active controller
    /// profile (virtual injection) — Game OS navigation is suppressed so that
    /// the game remains fully playable through the mapped profile.
    /// </summary>
    /// <summary>The built-in file explorer takes every key while open.</summary>
    private static bool HandleFolderBrowserKey(MainViewModel vm, Key key)
    {
        var fb = vm.FolderBrowserVm;
        if (!fb.IsOpen) return false;
        string name = key switch
        {
            Key.Up => "Up", Key.Down => "Down", Key.PageUp => "PageUp", Key.PageDown => "PageDown",
            Key.Enter => "A", Key.Escape or Key.BrowserBack or Key.Left => "B", Key.Y => "Y", Key.X => "X",
            _ => "",
        };
        return name.Length == 0 || fb.HandleKey(name);
    }

    /// <summary>While the Start game menu is open it takes every key; returns true when it handled one.</summary>
    private static bool HandleGameMenuKey(MainViewModel vm, Key key)
    {
        if (!vm.IsGameMenuOpen) return false;
        switch (key)
        {
            case Key.Up:    vm.MoveGameMenu(-1); break;
            case Key.Down:  vm.MoveGameMenu(1);  break;
            case Key.Enter: vm.ActivateGameMenu(); break;
            case Key.Escape:
            case Key.BrowserBack:
            case Key.Y:
            case Key.Apps:  vm.CloseGameMenu(); break;
        }
        return true;
    }

    private void HandleControllerKey(Key key)
    {
        ScheduleScrollHighlightedIntoView();
        Services.NavSoundService.PlayForKey(key);
        if (_boundVm == null) return;
        var vm = _boundVm;

        if (HandleFolderBrowserKey(vm, key)) return;

        if (vm.IsSettings && HandleSettingsKeyboard(vm.SettingsVm, key)) return;

        if (HandleOpenComboBoxKey(key)) return;

        if (vm.ShowFirstRun) { HandleFirstRunKey(vm, key); return; }

        if (vm.ShowLogin) { HandleLoginKey(vm, key); return; }

        if (HandleGameMenuKey(vm, key)) return;

        // If the overlay quick menu window is visible, forward all input to its VM.
        if (_quickMenuWindow?.IsVisible == true)
        {
            var qvm = vm.QuickMenuVm;
            if (qvm.HandleKeyboardKey(key)) return;
            bool isXb360Overlay = qvm.IsXb360Theme;
            switch (key)
            {
                case Key.PageUp:
                    if (isXb360Overlay) qvm.CycleXb360Blade(-1); else qvm.MoveHubSelection(-1);
                    return;
                case Key.PageDown:
                    if (isXb360Overlay) qvm.CycleXb360Blade(1); else qvm.MoveHubSelection(1);
                    return;
                case Key.Left:
                    if (isXb360Overlay) qvm.CycleXb360Blade(-1); else qvm.MoveHubSelection(-1);
                    return;
                case Key.Right:
                    if (isXb360Overlay) qvm.MoveXb360Blade(1); else qvm.MoveHubSelection(1);
                    return;
                case Key.Up:
                    if (isXb360Overlay) qvm.MoveXb360CenterItem(-1); else qvm.MoveHubItem(-1);
                    return;
                case Key.Down:
                    if (isXb360Overlay) qvm.MoveXb360CenterItem(1); else qvm.MoveHubItem(1);
                    return;
                case Key.Enter:
                    qvm.ActivateSelectedHub();
                    return;
                case Key.Y:
                    if (isXb360Overlay) qvm.GoToGameOsHomeCommand.Execute(null);
                    return;
                case Key.Escape:
                    if (!qvm.HandleBackNavigation()) qvm.DismissCommand.Execute(null);
                    return;
            }
            return;
        }

        // While the inline quick menu is open, prioritise its navigation.
        if (vm.ShowQuickMenu)
        {
            if (vm.QuickMenuVm.HandleKeyboardKey(key)) return;
            bool isXb360QuickMenu = vm.QuickMenuVm.IsXb360Theme;
            switch (key)
            {
                case Key.PageUp:
                    if (isXb360QuickMenu) vm.QuickMenuVm.CycleXb360Blade(-1);
                    else vm.QuickMenuVm.MoveHubSelection(-1);
                    return;
                case Key.PageDown:
                    if (isXb360QuickMenu) vm.QuickMenuVm.CycleXb360Blade(1);
                    else vm.QuickMenuVm.MoveHubSelection(1);
                    return;
                case Key.Left:
                    if (isXb360QuickMenu) vm.QuickMenuVm.CycleXb360Blade(-1);
                    else vm.QuickMenuVm.MoveHubSelection(-1);
                    return;
                case Key.Right:
                    if (isXb360QuickMenu) vm.QuickMenuVm.MoveXb360Blade(1);
                    else vm.QuickMenuVm.MoveHubSelection(1);
                    return;
                case Key.Up:
                    if (isXb360QuickMenu) vm.QuickMenuVm.MoveXb360CenterItem(-1);
                    else vm.QuickMenuVm.MoveHubItem(-1);
                    return;
                case Key.Down:
                    if (isXb360QuickMenu) vm.QuickMenuVm.MoveXb360CenterItem(1);
                    else vm.QuickMenuVm.MoveHubItem(1);
                    return;
                case Key.Enter:
                    vm.QuickMenuVm.ActivateSelectedHub();
                    return;
                case Key.Y:
                    if (isXb360QuickMenu) vm.QuickMenuVm.GoToGameOsHomeCommand.Execute(null);
                    return;
                case Key.Escape:
                    if (!vm.QuickMenuVm.HandleBackNavigation()) vm.ShowQuickMenu = false;
                    return;
            }
            return;
        }

        // Built-in capture viewer: B closes, X opens the Share / Delete menu
        if (vm.ShowDetail && vm.DetailVm.HandleViewerKey(key)) return;

        // A game is running and the quick menu is closed — block Game OS navigation
        // and inject the button press into the game via the active controller profile.
        // The Start / Guide callbacks bypass this guard entirely (handled above through
        // the OnStart / OnGuide wiring) so they continue to open the Quick Menu.
        if (vm.DetailVm.IsGameRunning)
        {
            string? xInputButtonName = key switch
            {
                Key.Up       => "DPadUp",
                Key.Down     => "DPadDown",
                Key.Left     => "DPadLeft",
                Key.Right    => "DPadRight",
                Key.Enter    => "A",
                Key.Escape   => "B",
                Key.X        => "X",
                Key.Y        => "Y",
                Key.PageUp   => "LeftShoulder",
                Key.PageDown => "RightShoulder",
                _            => null
            };
            if (xInputButtonName != null)
                _controllerInjector.InjectPress(xInputButtonName);
            return;
        }

        // ── Wii / Switch game card open: it owns the buttons ──
        if (vm.ShowGameCard && !vm.ShowQuickMenu && HandleGameCardKey(vm, key)) return;

        // ── Nav sidebar open: Up/Down move highlight; Enter navigates to highlighted item ──
        if (vm.IsNavExpanded && !vm.ShowDetail && !vm.ShowFriendProfile)
        {
            switch (key)
            {
                case Key.Up:
                    vm.NavHighlightIndex = Math.Max(0, vm.NavHighlightIndex - 1);
                    return;
                case Key.Down:
                    vm.NavHighlightIndex = Math.Min(_navPages.Length - 1, vm.NavHighlightIndex + 1);
                    return;
                case Key.Enter:
                case Key.Y:
                    // Navigate to highlighted item (nav auto-closes via Navigate())
                    vm.NavigateCommand.Execute(_navPages[vm.NavHighlightIndex]);
                    return;
                case Key.Escape:
                    vm.IsNavExpanded = false;
                    return;
                case Key.Right:
                    vm.IsNavExpanded = false;
                    return;
            }
        }

        // A game is running and the quick menu is closed — block Game OS navigation
        // and inject the button press into the game via the active controller profile.
        // The Start / Guide callbacks bypass this guard entirely (handled above through
        // the OnStart / OnGuide wiring) so they continue to open the Quick Menu.
        if (vm.DetailVm.IsGameRunning)
        {
            string? xInputButtonName = key switch
            {
                Key.Up       => "DPadUp",
                Key.Down     => "DPadDown",
                Key.Left     => "DPadLeft",
                Key.Right    => "DPadRight",
                Key.Enter    => "A",
                Key.Escape   => "B",
                Key.X        => "X",
                Key.Y        => "Y",
                Key.PageUp   => "LeftShoulder",
                Key.PageDown => "RightShoulder",
                _            => null
            };
            if (xInputButtonName != null)
                _controllerInjector.InjectPress(xInputButtonName);
            return;
        }

        // Game detail: D-pad moves the highlight, A activates, B / Y go back
        if (vm.ShowDetail && !vm.IsNavExpanded)
        {
            switch (key)
            {
                case Key.Up:
                case Key.Down:
                case Key.Left:
                case Key.Right:
                case Key.Enter:
                    DetailHost?.HandleNavKey(key, activateWithEnter: true);
                    return;
                case Key.PageUp:
                case Key.PageDown:
                    if (vm.DetailVm.ShowSettings)
                    {
                        vm.DetailVm.StepSettingsTab(key == Key.PageDown ? 1 : -1);
                        return;
                    }
                    break;
                case Key.Escape:
                case Key.Y:
                    if (DetailHost != null) DetailHost.HandleBack();
                    else vm.DetailVm.CloseCommand.Execute(null);
                    return;
            }
        }

        // XB360 dashboard navigation (blade-style carousel)
        bool isXb360 = DashboardCatalog.IsXb360(vm.SettingsVm.DesignTheme);
        if (vm.IsHome && (isXb360 && vm.DashboardVm.Options.IsXb360Kinetic || vm.DashboardVm.Options.IsXbOne) && !vm.IsNavExpanded && !vm.ShowDetail && !vm.ShowFriendProfile
            && key is Key.Left or Key.Right or Key.Up or Key.Down or Key.Enter or Key.PageUp or Key.PageDown or Key.X)
        {
            var kr = vm.DashboardVm.HandleKineticKey(key.ToString());
            if (kr == KineticKeyResult.OpenNav) OpenNavWithCurrentHighlight(vm);
            if (kr != KineticKeyResult.NotHandled) return;
        }
        if (vm.IsHome && isXb360 && !vm.DashboardVm.Options.IsXb360Kinetic && !vm.IsNavExpanded && !vm.ShowDetail && !vm.ShowFriendProfile)
        {
            switch (key)
            {
                case Key.Left:  vm.DashboardVm.MoveXb360Blade(-1); return;
                case Key.Right: vm.DashboardVm.MoveXb360Blade(1);  return;
                case Key.Up:    vm.DashboardVm.MoveXb360GameFocus(-1); return;
                case Key.Down:  vm.DashboardVm.MoveXb360GameFocus(1);  return;
                case Key.PageUp:   vm.DashboardVm.MoveXb360Blade(-1); return;
                case Key.PageDown: vm.DashboardVm.MoveXb360Blade(1);  return;
                case Key.Enter: vm.DashboardVm.ActivateXb360(); return;
                case Key.X:     vm.DashboardVm.PlayXb360FocusedGameCommand.Execute(null); return;
                case Key.Y:     vm.DashboardVm.OpenXb360FocusedGameDetailCommand.Execute(null); return;
            }
        }

        // Wii Menu dashboard
        if (vm.IsHome && string.Equals(vm.SettingsVm.DesignTheme, "Wii", StringComparison.OrdinalIgnoreCase) &&
            !vm.IsNavExpanded && !vm.ShowDetail && !vm.ShowFriendProfile)
        {
            if (HandleWiiDashboardKey(vm, key)) return;
        }

        // Default dashboard: hero, Continue Playing cards, Media cards and Recent Achievements
        bool isDefaultDashController = string.Equals(vm.SettingsVm.DesignTheme, "Default", StringComparison.OrdinalIgnoreCase);
        if (vm.IsHome && isDefaultDashController && !vm.IsNavExpanded && !vm.ShowDetail && !vm.ShowFriendProfile)
        {
            switch (key)
            {
                case Key.Right:
                    vm.DashboardVm.MoveDefaultFocus(1, 0);
                    return;
                case Key.Down:
                    vm.DashboardVm.MoveDefaultFocus(0, 1);
                    return;
                case Key.Left:
                    if (vm.DashboardVm.IsAtDefaultFirstItem) OpenNavWithCurrentHighlight(vm);
                    else vm.DashboardVm.MoveDefaultFocus(-1, 0);
                    return;
                case Key.Up:
                    vm.DashboardVm.MoveDefaultFocus(0, -1);
                    return;
                case Key.Enter:
                    vm.DashboardVm.OpenDefaultFocused();
                    return;
                case Key.X:
                    vm.DashboardVm.PlayDefaultFocused();
                    return;
            }
        }

        if (vm.IsHome && string.Equals(vm.SettingsVm.DesignTheme, "Switch", StringComparison.OrdinalIgnoreCase)
            && !vm.IsNavExpanded && !vm.ShowDetail && !vm.ShowFriendProfile
            && key is Key.Left or Key.Right or Key.Up or Key.Down or Key.Enter
            && vm.DashboardVm.HandleSwitchBarKey(key.ToString()))
            return;

        if (vm.IsHome && !vm.IsNavExpanded && !vm.ShowDetail && !vm.ShowFriendProfile && TrySteamDashboardKey(vm, key))
            return;

        // PS5 / Switch dashboard navigation
        bool usesCardDashboardNavigationController =
            string.Equals(vm.SettingsVm.DesignTheme, "PS5",    StringComparison.OrdinalIgnoreCase) ||
            string.Equals(vm.SettingsVm.DesignTheme, "PS6",    StringComparison.OrdinalIgnoreCase) ||
            string.Equals(vm.SettingsVm.DesignTheme, "Switch", StringComparison.OrdinalIgnoreCase);
        if (vm.IsHome && usesCardDashboardNavigationController && !vm.IsNavExpanded && !vm.ShowDetail && !vm.ShowFriendProfile)
        {
            bool isPs6Dashboard = string.Equals(vm.SettingsVm.DesignTheme, "PS6", StringComparison.OrdinalIgnoreCase);
            if (isPs6Dashboard && vm.DashboardVm.HandlePs6DockKey(key))
                return;
            if (!isPs6Dashboard &&
                string.Equals(vm.SettingsVm.DesignTheme, "PS5", StringComparison.OrdinalIgnoreCase) &&
                vm.DashboardVm.HandlePs5ShelfKey(key))
                return;
            switch (key)
            {
                case Key.Right:
                    vm.DashboardVm.MoveFocus(1);
                    return;
                case Key.Left:
                    // At first card (index 0) or no focused card → open nav menu
                    if (vm.DashboardVm.IsAtFirstTile)
                    {
                        OpenNavWithCurrentHighlight(vm);
                        return;
                    }
                    vm.DashboardVm.MoveFocus(-1);
                    return;
                case Key.Down:
                    OpenNavWithCurrentHighlight(vm);
                    return;
                case Key.Up:
                    // Move to previous recent game card
                    if (!vm.DashboardVm.IsAtFirstTile)
                        vm.DashboardVm.MoveFocus(-1);
                    return;
                case Key.Enter:
                    // A button → open game detail/info page
                    vm.DashboardVm.ActivateFocusedTile();
                    return;
                case Key.X:
                    // X → launch the highlighted game
                    vm.DashboardVm.LaunchFocusedTile();
                    return;
            }
        }

        if (!vm.IsSettings) _settingsInContent = false;
        // Settings controller navigation (left menu ↔ right content)
        if (vm.IsSettings && !vm.ShowDetail && !vm.ShowFriendProfile && !vm.IsNavExpanded)
        {
            if (HandleSettingsKey(vm, key, false, controller: true))
                return;
        }

        // Media (Movies & TV / Music) controller navigation
        if (vm.IsMediaOrMusic && !vm.ShowDetail && !vm.ShowFriendProfile && !vm.IsNavExpanded)
        {
            if (HandleMediaKey(vm, key))
                return;
        }

        // Library controller navigation shortcuts
        if (vm.IsLibrary && !vm.ShowDetail && !vm.ShowFriendProfile && !vm.IsNavExpanded)
        {
            if (HandleLibraryKey(vm, key, false))
                return;
        }

        // Downloads controller navigation
        if (vm.IsDownloads && !vm.ShowDetail && !vm.ShowFriendProfile && !vm.IsNavExpanded)
        {
            if (HandleDownloadsKey(vm, key))
                return;
        }

        // Friends / Inbox controller navigation
        if ((vm.IsFriends || vm.IsInbox) && !vm.ShowDetail && !vm.ShowFriendProfile && !vm.IsNavExpanded)
        {
            if (HandleSocialKey(vm, key))
                return;
        }

        // Store controller navigation
        if (vm.IsStore && !vm.ShowDetail && !vm.ShowFriendProfile && !vm.IsNavExpanded)
        {
            if (HandleStoreKey(vm, key, false))
                return;
        }

        // Global navigation — back, page prev/next, nav sidebar, and confirm
        switch (key)
        {
            case Key.Escape:
                if (vm.ShowDetail)             vm.DetailVm.CloseCommand.Execute(null);
                else if (vm.ShowFriendProfile) vm.CloseFriendProfileCommand.Execute(null);
                else if (vm.IsNavExpanded)     vm.IsNavExpanded = false;
                break;

            // Y (triangle / Y-button) = back/cancel at global level (when not library/store/dashboard)
            case Key.Y:
                if (vm.ShowDetail)             vm.DetailVm.CloseCommand.Execute(null);
                else if (vm.ShowFriendProfile) vm.CloseFriendProfileCommand.Execute(null);
                else if (vm.IsNavExpanded)     vm.IsNavExpanded = false;
                break;

            case Key.PageUp:
                if (!vm.ShowDetail && !vm.ShowFriendProfile) NavigatePrev(vm);
                break;

            case Key.PageDown:
                if (!vm.ShowDetail && !vm.ShowFriendProfile) NavigateNext(vm);
                break;

            case Key.Left:
                // On the dashboard, Left is consumed by card-focus logic above.
                // Elsewhere, Left opens the nav sidebar.
                if (!vm.ShowDetail && !vm.ShowFriendProfile && !vm.IsNavExpanded && !vm.IsHome)
                    OpenNavWithCurrentHighlight(vm);
                break;

            case Key.Right:
                if (!vm.ShowDetail && !vm.ShowFriendProfile && vm.IsNavExpanded)
                    vm.IsNavExpanded = false;
                break;
        }
    }
}
