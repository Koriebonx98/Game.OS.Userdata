using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Presenters;
using Avalonia.Input;
using Avalonia.Threading;
using AvaloniaWebView;
using GameLauncher.Services;
using GameLauncher.ViewModels;

namespace GameLauncher.Views;

/// <summary>
/// Hosts one WebView per tab, drives the in-page virtual mouse from the controller (left stick),
/// and applies the ad blocker. The cursor is drawn inside the page (a native WebView always paints above Avalonia content).
/// </summary>
public partial class BrowserView : UserControl
{
    private readonly Dictionary<Guid, WebView> _webViews = new();
    private readonly BrowserGamepad _pad = new();
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromMilliseconds(16) };
    private BrowserViewModel? _vm;
    private double _cx = 200, _cy = 200, _sentX = -1, _sentY = -1;
    private double _menuAccum, _kbAccumX, _kbAccumY;
    private int _tick;
    private DateTime _resolveUntil;
    private string _lastGo = "";
    private bool _scriptBusy;
    private double _pendingScroll;
    private string _pageScript = "";

    public BrowserView()
    {
        InitializeComponent();
        DataContextChanged += (_, _) => Bind();
        AttachedToVisualTree += (_, _) => _timer.Start();
        DetachedFromVisualTree += (_, _) => _timer.Stop();
        _timer.Tick += OnTick;
        WirePad();
    }

    private void Bind()
    {
        if (_vm != null) Unbind(_vm);
        _vm = DataContext as BrowserViewModel;
        if (_vm == null) return;
        _vm.NavigateRequested += OnNavigate;
        _vm.TabAdded += OnTabAdded;
        _vm.TabClosed += OnTabClosed;
        _vm.TabSelected += OnTabSelected;
        _vm.GoBackRequested += () => Run("history.back()");
        _vm.GoForwardRequested += () => Run("history.forward()");
        _vm.ReloadRequested += () => Run("location.reload()");
        _vm.FocusAddressRequested += FocusAddress;
        _vm.ExophasePickRequested += () => _ = UseExophasePageAsync();
        _vm.AutoResolveRequested += () => { _resolveUntil = DateTime.UtcNow.AddMinutes(3); _lastGo = ""; _vm.StatusText = "Looking for the real download link…"; };
        _vm.CaptureLoginRequested += store => _ = CaptureLoginAsync(store);
        _vm.ElementBlockerRequested += () => Run("window.__gos&&__gos.pick()");
        _vm.PropertyChanged += OnVmPropertyChanged;
        _vm.Keyboard.PropertyChanged += (_, e) => { if (e.PropertyName == nameof(OnScreenKeyboardViewModel.IsOpen)) UpdateVisibility(); };
        foreach (var t in _vm.Tabs) OnTabAdded(t);
        UpdateVisibility();
    }

    private void Unbind(BrowserViewModel vm)
    {
        vm.NavigateRequested -= OnNavigate;
        vm.TabAdded -= OnTabAdded;
        vm.TabClosed -= OnTabClosed;
        vm.TabSelected -= OnTabSelected;
        vm.PropertyChanged -= OnVmPropertyChanged;
    }

    private void OnVmPropertyChanged(object? s, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(BrowserViewModel.IsMenuOpen) or nameof(BrowserViewModel.SuspendWebView) or nameof(BrowserViewModel.IsActive) or nameof(BrowserViewModel.ActiveTab))
            UpdateVisibility();
        if (e.PropertyName is nameof(BrowserViewModel.MenuIndex) or nameof(BrowserViewModel.IsMenuOpen))
            Dispatcher.UIThread.Post(HighlightMenu, DispatcherPriority.Background);
        if (e.PropertyName == nameof(BrowserViewModel.IsActive) && _vm?.IsActive == true)
        {
            _pad.CursorSpeed = _vm.Settings.CursorSpeed;
            _pad.ScrollSpeed = _vm.Settings.ScrollSpeed;
            _pad.Reset();
            UpdatePageScript();
            if (_vm.Tabs.Count == 0) _vm.EnsureTab();
        }
    }

    private void UpdatePageScript()
    {
        if (_vm == null) return;
        string? host = ActiveHost();
        string? block = _vm.Settings.AdBlockEnabled ? AdBlockService.BuildPageScript(host, _vm.Settings.AdBlockCosmetic, _vm.Settings.BlockPopups) : null;
        _pageScript = CursorScript + (block ?? "");
    }

    private string? ActiveHost()
    {
        string? url = _vm?.ActiveTab?.Url;
        return Uri.TryCreate(url, UriKind.Absolute, out var u) ? u.Host : null;
    }

    private void UpdateVisibility()
    {
        if (_vm == null) return;
        bool show = _vm.IsActive && !_vm.IsMenuOpen && !_vm.SuspendWebView && !_vm.Keyboard.IsOpen;
        foreach (var (id, wv) in _webViews)
            wv.IsVisible = show && _vm.ActiveTab?.Id == id;
    }

    // ── Tabs / WebViews ───────────────────────────────────────────────────

    private void OnTabAdded(BrowserTabVm tab)
    {
        if (_webViews.ContainsKey(tab.Id)) return;
        var wv = new WebView { HorizontalAlignment = Avalonia.Layout.HorizontalAlignment.Stretch, VerticalAlignment = Avalonia.Layout.VerticalAlignment.Stretch, IsVisible = false };
        wv.NavigationStarting += (_, e) => OnNavigationStarting(tab, e);
        wv.NavigationCompleted += (_, e) => OnNavigationCompleted(tab, wv, e);
        wv.WebViewNewWindowRequested += (_, e) => OnNewWindow(tab, e);
        _webViews[tab.Id] = wv;
        this.FindControl<Panel>("WebHost")!.Children.Insert(0, wv);
    }

    private void OnTabClosed(BrowserTabVm tab)
    {
        if (!_webViews.Remove(tab.Id, out var wv)) return;
        this.FindControl<Panel>("WebHost")!.Children.Remove(wv);
    }

    private void OnTabSelected(BrowserTabVm? tab)
    {
        UpdateVisibility();
        UpdatePageScript();
    }

    private void OnNavigate(BrowserTabVm tab, string url)
    {
        if (!_webViews.TryGetValue(tab.Id, out var wv)) return;
        if (_vm != null && _vm.Settings.AdBlockEnabled && AdBlockService.ShouldBlock(url, null))
        {
            _vm.StatusText = "🛡 Blocked by ad blocker";
            return;
        }
        tab.IsLoading = true;
        if (Uri.TryCreate(url, UriKind.Absolute, out var u)) wv.Url = u;
    }

    private void OnNavigationStarting(BrowserTabVm tab, dynamic e)
    {
        try
        {
            string url = e.Url?.ToString() ?? "";
            if (_vm == null || url.Length == 0) return;
            if (_vm.Settings.InterceptDownloads && DownloadManagerService.LooksLikeDownload(url))
            {
                e.Cancel = true;
                Dispatcher.UIThread.Post(() => StartDownload(tab, url));
                return;
            }
            if (_vm.Settings.InterceptDownloads && !_probeBypass.Remove(url) && DownloadManagerService.LooksLikeDownloadEndpoint(url))
            {
                // Extension-less file links: hold the navigation, ask the server what it is, then download or resume navigating.
                e.Cancel = true;
                Dispatcher.UIThread.Post(() => _ = ProbeAndRouteAsync(tab, url));
                return;
            }
            if (_vm.Settings.AdBlockEnabled && AdBlockService.ShouldBlock(url, ActiveHost()))
            {
                e.Cancel = true;
                Dispatcher.UIThread.Post(() => _vm.StatusText = $"🛡 Blocked {new Uri(url).Host}");
                return;
            }
            if (IsUnexpectedRedirect(tab, url))
            {
                e.Cancel = true;
                Dispatcher.UIThread.Post(() => ShowRedirectPrompt(tab, url));
                return;
            }
            Dispatcher.UIThread.Post(() => { tab.IsLoading = true; _vm.UpdateTab(tab, url, null); });
        }
        catch { /* never throw into the web view */ }
    }

    private async void OnNavigationCompleted(BrowserTabVm tab, WebView wv, dynamic e)
    {
        try
        {
            string url = e.Url?.ToString() ?? tab.Url;
            await Dispatcher.UIThread.InvokeAsync(() => { tab.IsLoading = false; _vm?.UpdateTab(tab, url, null); });
            if (_vm?.ActiveTab == tab) UpdatePageScript();
            string? title = await wv.ExecuteScriptAsync("document.title");
            title = Unquote(title);
            await Dispatcher.UIThread.InvokeAsync(() => _vm?.UpdateTab(tab, url, string.IsNullOrWhiteSpace(title) ? new Uri(url).Host : title));
            await InjectAsync(wv);
            if (url.StartsWith("https://www.epicgames.com/id/api/redirect", StringComparison.OrdinalIgnoreCase))
                await CaptureEpicCodeAsync(wv);
        }
        catch { /* page may have navigated away */ }
    }

    private const string EpicRedirectUrl = "https://www.epicgames.com/id/api/redirect?clientId=34a02cf8f4414e29b15921876da36f9a&responseType=code";

    private async Task CaptureEpicCodeAsync(WebView wv)
    {
        if (_vm == null) return;
        string? body = Unquote(await wv.ExecuteScriptAsync("document.body ? document.body.innerText : ''"));
        string code = StoreLibraryFetcher.ParseEpicRedirectCode(body);
        if (code.Length == 0)
        {
            _vm.StatusText = "Epic: not signed in – log in, then choose 'Capture login' again";
            _vm.Go("https://www.epicgames.com/id/login");
            return;
        }
        var acct = StoreAccountsService.Get("Epic Games");
        StoreAccountsService.Set("Epic Games", acct.ApiKey, acct.UserId, code);
        StoreAccountsService.CaptureToken("Epic Games", code);
        _vm.StatusText = "Epic Games login saved – syncing library…";
        _ = Task.Run(async () =>
        {
            var lines = await StoreLibraryFetcher.SyncAllAsync();
            Dispatcher.UIThread.Post(() => _vm.StatusText = lines.FirstOrDefault(l => l.StartsWith("Epic")) ?? "Epic sync done");
        });
    }

    private readonly HashSet<string> _probeBypass = new();
    private bool _devMode;
    private readonly HashSet<string> _redirectAllowed = new(StringComparer.OrdinalIgnoreCase);

    private bool IsUnexpectedRedirect(BrowserTabVm tab, string url)
    {
        if (!_devMode || !Uri.TryCreate(url, UriKind.Absolute, out var to) || (to.Scheme != "http" && to.Scheme != "https")) return false;
        if (_redirectAllowed.Contains(to.Host)) return false;
        return !Uri.TryCreate(tab.Url, UriKind.Absolute, out var from) || !string.Equals(from.Host, to.Host, StringComparison.OrdinalIgnoreCase);
    }

    private async void ShowRedirectPrompt(BrowserTabVm tab, string url)
    {
        if (!_webViews.TryGetValue(tab.Id, out var wv) || !Uri.TryCreate(url, UriKind.Absolute, out var u)) return;
        string uj = JsonSerializer.Serialize(url), hj = JsonSerializer.Serialize(u.Host);
        string js = "(function(){var u=" + uj + ",h=" + hj + ";if(!window.__gos)return;var p=document.createElement('div');" +
            "p.style.cssText='position:fixed;z-index:2147483647;top:50%;left:50%;transform:translate(-50%,-50%);background:#161b22;color:#e6edf3;font:13px sans-serif;padding:16px;border:1px solid #f85149;border-radius:10px;max-width:460px;word-break:break-all';" +
            "var m=document.createElement('div');m.style.marginBottom='12px';m.textContent='This page tried to redirect to '+u+'. Was this intended?';p.appendChild(m);" +
            "function b(l,f){var x=document.createElement('button');x.textContent=l;x.style.cssText='margin:4px 6px 0 0;padding:6px 12px;background:#21262d;color:#e6edf3;border:1px solid #30363d;border-radius:6px;cursor:pointer';x.addEventListener('click',function(e){e.preventDefault();e.stopPropagation();p.remove();f();});p.appendChild(x);}" +
            "b('Yes, allow',function(){__gos.push({t:'redirYes',u:u,h:h});});b('No, block '+h,function(){__gos.push({t:'redirNo',h:h});});" +
            "document.documentElement.appendChild(p);})();";
        try { await wv.ExecuteScriptAsync(js); } catch { }
    }

    private async Task ProbeAndRouteAsync(BrowserTabVm tab, string url)
    {
        if (_vm == null) return;
        string referer = tab.Url ?? "";
        string cookie = await GetCookieAsync(tab);
        bool isFile = await DownloadManagerService.ProbeIsDownloadAsync(url, referer, cookie);
        if (isFile) { _vm.RequestDownload(url, referer, cookie); return; }
        _probeBypass.Add(url);
        OnNavigate(tab, url);
    }

    private async Task<string> GetCookieAsync(BrowserTabVm tab)
    {
        try
        {
            if (_webViews.TryGetValue(tab.Id, out var wv))
                return Unquote(await wv.ExecuteScriptAsync("document.cookie")) ?? "";
        }
        catch { }
        return "";
    }

    private async void StartDownload(BrowserTabVm tab, string url)
    {
        if (_vm == null) return;
        string cookie = await GetCookieAsync(tab);
        _vm.RequestDownload(url, tab.Url ?? "", cookie);
    }

    private void OnNewWindow(BrowserTabVm from, dynamic e)
    {
        try
        {
            string url = e.Url?.ToString() ?? "";
            e.Handled = true;
            if (url.Length == 0 || _vm == null) return;
            if (_vm.Settings.InterceptDownloads && DownloadManagerService.LooksLikeDownload(url))
                Dispatcher.UIThread.Post(() => StartDownload(from, url));
            else if (_vm.Settings.InterceptDownloads && DownloadManagerService.LooksLikeDownloadEndpoint(url))
                Dispatcher.UIThread.Post(() => _ = ProbeAndRouteAsync(from, url));
            else if (IsUnexpectedRedirect(from, url))
                Dispatcher.UIThread.Post(() => ShowRedirectPrompt(from, url));
            else if (!(_vm.Settings.BlockPopups && _vm.Settings.AdBlockEnabled && AdBlockService.ShouldBlock(url, null)))
                Dispatcher.UIThread.Post(() => _vm.NewTab(url));
        }
        catch { }
    }

    private static string? Unquote(string? s)
    {
        if (string.IsNullOrEmpty(s)) return s;
        try { return JsonSerializer.Deserialize<string>(s); } catch { return s.Trim('"'); }
    }

    private WebView? Active => _vm?.ActiveTab != null && _webViews.TryGetValue(_vm.ActiveTab.Id, out var w) ? w : null;

    private async Task InjectAsync(WebView wv)
    {
        if (string.IsNullOrEmpty(_pageScript)) UpdatePageScript();
        try { await wv.ExecuteScriptAsync(_pageScript); } catch { }
    }

    private async void Run(string script)
    {
        try { var w = Active; if (w != null) await w.ExecuteScriptAsync(script); } catch { }
    }

    // ── Controller ────────────────────────────────────────────────────────

    private void WirePad()
    {
        _pad.OnCursorMove = (dx, dy) =>
        {
            if (_vm?.Keyboard.IsOpen == true)
            {
                _kbAccumX += dx; _kbAccumY += dy;
                if (Math.Abs(_kbAccumX) > 45) { _vm.Keyboard.Move(_kbAccumX > 0 ? 1 : -1, 0); _kbAccumX = 0; }
                if (Math.Abs(_kbAccumY) > 45) { _vm.Keyboard.Move(0, _kbAccumY > 0 ? 1 : -1); _kbAccumY = 0; }
                return;
            }
            if (_vm?.IsMenuOpen == true)
            {
                _menuAccum += dy;
                if (Math.Abs(_menuAccum) > 45) { _vm.MoveMenu(_menuAccum > 0 ? 1 : -1); _menuAccum = 0; }
                return;
            }
            if (WebHostBounds() is not { } b) return;
            _cx = Math.Clamp(_cx + dx, 0, Math.Max(1, b.Width - 1));
            _cy = Math.Clamp(_cy + dy, 0, Math.Max(1, b.Height - 1));
        };
        _pad.OnScroll = dy => { if (_vm?.IsMenuOpen != true && _vm?.Keyboard.IsOpen != true) _pendingScroll += dy; };
        _pad.OnDpad = (dx, dy) =>
        {
            if (_vm == null) return;
            if (_vm.Keyboard.IsOpen) { _vm.Keyboard.Move(dx, dy); return; }
            if (_vm.Downloads?.IsPromptOpen == true) { _vm.Downloads.PromptMove(dx, dy); return; }
            if (_vm.IsMenuOpen && dy != 0) _vm.MoveMenu(dy);
        };
        _pad.OnA = () =>
        {
            if (_vm == null) return;
            if (_vm.Keyboard.IsOpen) { _vm.Keyboard.PressSelected(); return; }
            if (_vm.Downloads?.IsPromptOpen == true) { _vm.Downloads.PromptActivate(); return; }
            if (_vm.IsMenuOpen) { _vm.ActivateMenu(); return; }
            Click(false);
        };
        _pad.OnX = () =>
        {
            if (_vm == null) return;
            if (_vm.Keyboard.IsOpen) { _vm.Keyboard.Backspace(); return; }
            if (_vm.IsMenuOpen) { _vm.RemoveSelectedFavourite(); return; }
            if (_vm.Downloads?.IsPromptOpen == true) return;
            Click(true);
        };
        _pad.OnY = () =>
        {
            if (_vm == null || _vm.Downloads?.IsPromptOpen == true) return;
            if (_vm.Keyboard.IsOpen) { _vm.Keyboard.HandleKey("Y"); return; }
            if (_vm.IsMenuOpen && _vm.RenameSelectedFavourite()) return;
            _vm.CloseMenu();
            FocusAddress();
        };
        _pad.OnB = () =>
        {
            if (_vm == null) return;
            if (_vm.Keyboard.IsOpen) { _vm.Keyboard.Close(); return; }
            if (_vm.Downloads?.IsPromptOpen == true) { _vm.Downloads.CancelPromptCommand.Execute(null); return; }
            if (_vm.IsMenuOpen) { _vm.CloseMenu(); return; }
            _vm.GoBack();
        };
        _pad.OnStart = () => { if (_vm?.Downloads?.IsPromptOpen != true && _vm?.Keyboard.IsOpen != true) _vm?.ToggleMenu(); };
        _pad.OnLb = () => { if (_vm?.IsMenuOpen != true && _vm?.Keyboard.IsOpen != true && _vm?.Downloads?.IsPromptOpen != true) _vm?.PreviousTab(); };
        _pad.OnRb = () => { if (_vm?.IsMenuOpen != true && _vm?.Keyboard.IsOpen != true && _vm?.Downloads?.IsPromptOpen != true) _vm?.NextTab(); };
    }

    private Rect? WebHostBounds() => this.FindControl<Panel>("WebHost")?.Bounds;

    private async void Click(bool right)
    {
        var w = Active;
        if (w == null) return;
        try
        {
            string res = Unquote(await w.ExecuteScriptAsync(right ? "window.__gos&&__gos.right()" : "window.__gos&&__gos.click()")) ?? "";
            if (res == "input" && _vm?.Settings.ShowOnScreenKeyboard == true) await OpenPageKeyboardAsync(w);
        }
        catch { }
    }

    /// <summary>Opens the launcher's on-screen keyboard bound to the web page input the virtual mouse just clicked.</summary>
    private async Task OpenPageKeyboardAsync(WebView w)
    {
        if (_vm == null) return;
        string initial = Unquote(await w.ExecuteScriptAsync("window.__gos?__gos.getText():''")) ?? "";
        _vm.Keyboard.Open(initial, "Type into the page", text => Run($"window.__gos&&__gos.setText({JsonSerializer.Serialize(text)})"),
            _ => Run("window.__gos&&__gos.submit()"));
    }

    private void FocusAddress()
    {
        var box = this.FindControl<TextBox>("AddressBox");
        if (box == null) return;
        if (_vm?.Settings.ShowOnScreenKeyboard == true)
        {
            _vm.Keyboard.Open(_vm.AddressText ?? "", "Search or enter address", t => _vm.AddressText = t, t => { _vm.AddressText = t; _vm.Go(null); });
            return;
        }
        box.Focus();
        box.SelectAll();
    }

    private void OnAddressKeyDown(object? sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter) { _vm?.Go(null); e.Handled = true; this.Focus(); }
        else if (e.Key == Key.Escape) { this.Focus(); e.Handled = true; }
    }

    private void OnMenuClick(object? sender, Avalonia.Interactivity.RoutedEventArgs e) => _vm?.ToggleMenu();

    private void HighlightMenu()
    {
        var list = this.FindControl<ItemsControl>("MenuList");
        if (list == null || _vm == null) return;
        for (int i = 0; i < list.ItemCount; i++)
        {
            if (list.ContainerFromIndex(i) is { } c && c is ContentPresenter cp && cp.Child is Button btn)
            {
                btn.Classes.Set("menu-hl", i == _vm.MenuIndex);
                if (i == _vm.MenuIndex) btn.BringIntoView();
            }
        }
    }

    private async void OnTick(object? sender, EventArgs e)
    {
        if (_vm == null || !_vm.IsActive) return;
        _pad.Poll();
        _tick++;

        var w = Active;
        if (w == null || !w.IsVisible || _scriptBusy) return;

        string? script = null;
        if (Math.Abs(_pendingScroll) >= 1)
        {
            script = $"window.__gos&&__gos.scroll({_pendingScroll:F1})";
            _pendingScroll = 0;
        }
        else if (Math.Abs(_cx - _sentX) > 0.5 || Math.Abs(_cy - _sentY) > 0.5)
        {
            script = $"window.__gos&&__gos.move({_cx:F0},{_cy:F0})";
            _sentX = _cx; _sentY = _cy;
        }
        else if (_tick % 30 == 0)
        {
            // Keeps the cursor + ad blocker alive across client-side navigations and collects queued context-menu actions.
            bool resolving = DateTime.UtcNow < _resolveUntil;
            script = _pageScript + (resolving ? ";window.__gos&&__gos.resolve();" : ";") + "window.__gos?__gos.drain():'[]'";
        }
        if (script == null) return;

        _scriptBusy = true;
        try
        {
            string? result = await w.ExecuteScriptAsync(script);
            if (_tick % 30 == 0) HandleQueue(Unquote(result));
        }
        catch { }
        finally { _scriptBusy = false; }
    }

    private void HandleQueue(string? json)
    {
        if (string.IsNullOrEmpty(json) || json == "[]" || _vm == null) return;
        try
        {
            foreach (var el in JsonDocument.Parse(json).RootElement.EnumerateArray())
            {
                string t = el.GetProperty("t").GetString() ?? "";
                string u = el.TryGetProperty("u", out var uu) ? uu.GetString() ?? "" : "";
                if (t == "tab" && u.Length > 0) _vm.NewTab(u);
                else if (t == "go" && u.Length > 0 && u != _lastGo) { _lastGo = u; _vm.Go(u); }
                else if (t == "dl" && u.Length > 0 && _vm.ActiveTab != null)
                {
                    if (DateTime.UtcNow < _resolveUntil) { _resolveUntil = default; _vm.StatusText = "Download link found"; }
                    StartDownload(_vm.ActiveTab, u);
                }
                else if (t == "hide" && el.TryGetProperty("s", out var sel) && el.TryGetProperty("h", out var hh)) AddBlockRule($"{hh.GetString()}##{sel.GetString()}");
                else if (t == "block" && u.Length == 0 && el.TryGetProperty("h", out var bh)) AddBlockRule(bh.GetString() ?? "");
                else if (t == "dev") _devMode = el.TryGetProperty("on", out var on) && on.GetBoolean();
                else if (t == "redirYes" && u.Length > 0 && el.TryGetProperty("h", out var yh)) { _redirectAllowed.Add(yh.GetString() ?? ""); _vm.Go(u); }
                else if (t == "redirNo" && el.TryGetProperty("h", out var nh)) AddBlockRule(nh.GetString() ?? "");
                else if (t == "probe" && u.Length > 0 && _vm.ActiveTab != null) _ = ProbeAndRouteAsync(_vm.ActiveTab, u);
            }
        }
        catch { }
    }

    /// <summary>Reads the Exophase page the user opened in this (visible) browser tab and hands its achievements to the report.</summary>
    private async Task UseExophasePageAsync()
    {
        if (_vm?.ExophasePicked == null || _vm.ActiveTab == null) return;
        var tab = _vm.ActiveTab;
        string url = tab.Url;
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)) return;
        _vm.StatusText = "Reading achievements from this page…";
        string basePath = uri.GetLeftPart(UriPartial.Path);
        bool isList = System.Text.RegularExpressions.Regex.IsMatch(basePath, @"/(achievements|trophies)/?$", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        var items = await ReadExophaseItemsAsync(1);
        if (items.Count == 0 && !isList)
        {
            // The game overview page has no list; open its achievements page in this tab and read that.
            _vm.Go(basePath.TrimEnd('/') + "/achievements/");
            items = await ReadExophaseItemsAsync(15);
        }
        if (items.Count == 0) { _vm.StatusText = "No achievements found on this page. Open the game's achievements (or trophies) page and try again."; return; }
        var list = items.Select((i, n) => new SourcedAchievement
        {
            achievementId = (n + 1).ToString(), name = i.Name, description = i.Description,
            iconUrl = Uri.TryCreate(i.Icon, UriKind.Absolute, out var iu) && iu.Scheme == Uri.UriSchemeHttps
                      && (iu.Host == "exophase.com" || iu.Host.EndsWith(".exophase.com", StringComparison.OrdinalIgnoreCase)) ? i.Icon : null,
            source = "exophase",
        }).ToList();
        string pageUrl = _vm.ActiveTab?.Url ?? url;
        string status;
        try { status = await _vm.ExophasePicked(pageUrl, list); }
        catch (Exception ex) { _vm.StatusText = "Could not use this page: " + ex.Message; return; }
        _vm.ExophasePickActive = false;
        _vm.ExophasePicked = null;
        _vm.StatusText = status;
    }

    private async Task<List<ExophaseItem>> ReadExophaseItemsAsync(int attempts)
    {
        for (int i = 0; i < attempts; i++)
        {
            if (i > 0) await Task.Delay(2000);
            var w = Active;
            if (w == null) break;
            try
            {
                var found = ExophaseScraper.Parse(await w.ExecuteScriptAsync(ExophaseScraper.Script));
                if (found is { Count: > 0 }) return found;
            }
            catch { }
        }
        return new();
    }

    private async Task CaptureLoginAsync(StoreInfo store)
    {
        var w = Active;
        if (w == null || _vm == null) return;
        if (store.Name == "Epic Games")
        {
            // Epic needs an OAuth code, not cookies: the redirect page returns it as JSON for a signed-in session.
            _vm.StatusText = "Requesting Epic authorization…";
            _vm.Go(EpicRedirectUrl);
            return;
        }
        string cookie = "";
        try { cookie = Unquote(await w.ExecuteScriptAsync("document.cookie")) ?? ""; } catch { }
        if (string.IsNullOrWhiteSpace(cookie)) { _vm.StatusText = $"No {store.Name} login found on this page — sign in first"; return; }
        StoreAccountsService.CaptureToken(store.Name, cookie);
        _vm.StatusText = $"{store.Name} login saved for this account";
    }

    /// <summary>Persists a rule created with the F12 element blocker and applies it right away.</summary>
    private void AddBlockRule(string rule)
    {
        if (_vm == null || string.IsNullOrWhiteSpace(rule)) return;
        var settings = AppSettingsService.Load();
        settings.Browser.CustomFilters = AdBlockService.AppendRule(settings.Browser.CustomFilters, rule);
        AppSettingsService.Save(settings);
        _vm.Settings.CustomFilters = settings.Browser.CustomFilters;
        AdBlockService.Configure(_vm.Settings.CustomFilters, _vm.Settings.AllowList);
        UpdatePageScript();
        _vm.StatusText = $"Blocked: {rule}";
    }

    // Cursor + virtual-mouse runtime injected into every page.
    private const string CursorScript = @"(function(){if(window.__gos)return;
var cur=document.createElement('div');cur.style.cssText='position:fixed;left:0;top:0;width:24px;height:24px;z-index:2147483647;pointer-events:none;display:none';
cur.innerHTML='<svg width=""24"" height=""24"" viewBox=""0 0 24 24""><path d=""M3 2 L3 19 L8 14.5 L11.5 22 L14.5 20.5 L11 13.5 L18 13.5 Z"" fill=""#fff"" stroke=""#000"" stroke-width=""1.4""/></svg>';
document.documentElement.appendChild(cur);
var x=200,y=200,q=[],menu=null,last=null,inp=null;
function under(){cur.style.display='none';var e=document.elementFromPoint(x,y);cur.style.display='block';return e;}
function fire(e,t,b){e.dispatchEvent(new MouseEvent(t,{bubbles:true,cancelable:true,view:window,clientX:x,clientY:y,button:b,buttons:b==2?2:(t=='mouseup'?0:1)}));}
function closeMenu(){if(menu){menu.remove();menu=null;}}
function isInput(e){return e&&(e.closest&&e.closest('input,textarea,select,[contenteditable=""true""],[contenteditable=""""]'));}
function scrollable(e){while(e&&e!==document.body&&e!==document.documentElement){var s=getComputedStyle(e);if((s.overflowY=='auto'||s.overflowY=='scroll')&&e.scrollHeight>e.clientHeight)return e;e=e.parentElement;}return null;}
function addItem(m,label,fn){var d=document.createElement('div');d.textContent=label;d.style.cssText='padding:8px 18px;color:#e6edf3;font:13px sans-serif;cursor:pointer;white-space:nowrap';d.__act=fn;m.appendChild(d);}
document.addEventListener('click',function(ev){var a=ev.target&&ev.target.closest?ev.target.closest('a[href]'):null;if(!a||!/^https?:/i.test(a.href))return;
 if(a.hasAttribute('download')){ev.preventDefault();ev.stopImmediatePropagation();q.push({t:'dl',u:a.href});}
 else if(/\/download|\/dl(\/|$)|[?&]download=/i.test(a.href)&&new URL(a.href).origin!==location.origin){ev.preventDefault();ev.stopImmediatePropagation();q.push({t:'probe',u:a.href});}},true);
var pk=null;
function selOf(e){if(e.id&&document.querySelectorAll('#'+CSS.escape(e.id)).length==1)return '#'+CSS.escape(e.id);var parts=[],n=e;while(n&&n.nodeType==1&&n!==document.body&&parts.length<5){var p=n.tagName.toLowerCase();if(n.id){parts.unshift('#'+CSS.escape(n.id));break;}var cl=(n.getAttribute('class')||'').split(/\s+/).filter(function(c){return c&&/^[A-Za-z_-][\w-]*$/.test(c);}).slice(0,2);if(cl.length)p+='.'+cl.join('.');else if(n.parentElement){var same=[].filter.call(n.parentElement.children,function(c){return c.tagName==n.tagName;});if(same.length>1)p+=':nth-of-type('+(same.indexOf(n)+1)+')';}parts.unshift(p);var sel=parts.join(' > ');try{if(document.querySelectorAll(sel).length==1)return sel;}catch(x){}n=n.parentElement;}return parts.join(' > ');}
function extHost(e){var l=e.closest&&e.closest('a[href]');var u=(l&&l.href)||e.src||'';try{var h=new URL(u,location.href).hostname;return h&&h!==location.hostname?h:'';}catch(x){return '';}}
function pickOff(){if(!pk)return;document.removeEventListener('mouseover',pk.over,true);document.removeEventListener('contextmenu',pk.click,true);document.removeEventListener('keydown',pk.key,true);pk.box.remove();pk.bar.remove();if(pk.panel)pk.panel.remove();pk=null;q.push({t:'dev',on:false});}
function pickOn(){if(pk){pickOff();return;}
 var box=document.createElement('div');box.style.cssText='position:fixed;z-index:2147483646;pointer-events:none;border:2px solid #f85149;background:rgba(248,81,73,.18);display:none';document.documentElement.appendChild(box);
 var bar=document.createElement('div');bar.style.cssText='position:fixed;z-index:2147483647;top:8px;left:50%;transform:translateX(-50%);background:#161b22;color:#e6edf3;font:13px sans-serif;padding:8px 14px;border:1px solid #f85149;border-radius:8px';bar.textContent='Dev mode: right-click / press X on an element to hide it. Redirects will ask for confirmation. (F12 to exit)';document.documentElement.appendChild(bar);
 pk={box:box,bar:bar,target:null,panel:null};
 pk.over=function(ev){if(pk.panel||ev.target===cur||(pk.bar&&pk.bar.contains(ev.target)))return;var t=ev.target;pk.target=t;var r=t.getBoundingClientRect();box.style.display='block';box.style.left=r.left+'px';box.style.top=r.top+'px';box.style.width=r.width+'px';box.style.height=r.height+'px';};
 pk.key=function(ev){if(ev.key==='x'||ev.key==='X'){if(isInput(ev.target)||pk.panel)return;ev.preventDefault();pk.click({target:pk.target,preventDefault:function(){},stopImmediatePropagation:function(){}});}};
 pk.click=function(ev){if(pk.panel&&pk.panel.contains(ev.target))return;ev.preventDefault();ev.stopImmediatePropagation();if(pk.panel)return;var t=pk.target||ev.target;if(!t||t===document.documentElement||t===document.body)return;
  var sel=selOf(t),host=extHost(t),panel=document.createElement('div');pk.panel=panel;
  panel.style.cssText='position:fixed;z-index:2147483647;top:50%;left:50%;transform:translate(-50%,-50%);background:#161b22;color:#e6edf3;font:13px sans-serif;padding:16px;border:1px solid #30363d;border-radius:10px;max-width:420px';
  var msg=document.createElement('div');msg.style.marginBottom='12px';msg.textContent='Hide this element on '+location.hostname+'?  '+sel+(host?'   (links to '+host+')':'');panel.appendChild(msg);
  function btn(label,fn){var b=document.createElement('button');b.textContent=label;b.style.cssText='margin:4px 6px 0 0;padding:6px 12px;background:#21262d;color:#e6edf3;border:1px solid #30363d;border-radius:6px;cursor:pointer';b.addEventListener('click',function(e){e.preventDefault();e.stopPropagation();fn();});panel.appendChild(b);}
  btn('Hide element',function(){q.push({t:'hide',s:sel,h:location.hostname});try{t.style.setProperty('display','none','important');}catch(x){}pickOff();});
  if(host)btn('Hide + block redirect domain',function(){q.push({t:'hide',s:sel,h:location.hostname});q.push({t:'block',h:host});try{t.style.setProperty('display','none','important');}catch(x){}pickOff();});
  btn('Cancel',function(){panel.remove();pk.panel=null;});
  document.documentElement.appendChild(panel);};
 document.addEventListener('mouseover',pk.over,true);document.addEventListener('contextmenu',pk.click,true);document.addEventListener('keydown',pk.key,true);q.push({t:'dev',on:true});}
document.addEventListener('keydown',function(ev){if(ev.key==='F12'){ev.preventDefault();pickOn();}},true);
window.__gos={
 pick:pickOn,
 push:function(o){q.push(o);},
 resolve:function(){var as=[].slice.call(document.querySelectorAll('a[href]'));
  function isBad(u){return window.__gosBad?window.__gosBad(u):false;}
  var PROV=['buzzheavier.com','gofile.io','pixeldrain.com','1fichier.com','mediafire.com','mega.nz','mega.io','datanodes.to','vikingfile.com','fuckingfast.co','krakenfiles.com','qiwi.gg','megaup.net','workupload.com','rootz.so','send.cm','uploadhaven.com','filepress.me','akirabox.com','bowfile.com','1cloudfile.com','ranoz.gg','gdrive.google.com','drive.google.com'];
  function isProv(h){h=(h||'').toLowerCase();return PROV.some(function(p){return h===p||h.endsWith('.'+p);});}
  function vis(e){var r=e.getBoundingClientRect();return r.width>4&&r.height>4&&getComputedStyle(e).visibility!='hidden';}
  for(var i=0;i<as.length;i++)if(/^magnet:/i.test(as[i].href)){q.push({t:'dl',u:as[i].href});return 'magnet';}
  for(i=0;i<as.length;i++){var u;try{u=new URL(as[i].href);}catch(x){continue;}if(!/^https?:$/.test(u.protocol))continue;
   if(/\.(zip|rar|7z|exe|iso|torrent|msi)$/i.test(u.pathname)&&!isBad(u.href)&&(isProv(u.hostname)||u.hostname===location.hostname)){q.push({t:'dl',u:u.href});return 'file';}}
  if(!isProv(location.hostname)){for(i=0;i<as.length;i++){try{u=new URL(as[i].href);}catch(x){continue;}if(/^https?:$/.test(u.protocol)&&isProv(u.hostname)&&!isBad(u.href)){q.push({t:'go',u:u.href});return 'go';}}return 'none';}
  window.__gosClicked=window.__gosClicked||new WeakSet();
  var bs=[].slice.call(document.querySelectorAll('a,button,[role=button],input[type=submit]'));
  for(i=0;i<bs.length;i++){var b=bs[i],t=(b.innerText||b.value||'').trim();
   if(t.length<40&&/^(free |slow |fast |direct )?(download|get link|continue|start download|generate link|create download link)\b/i.test(t)&&vis(b)&&!window.__gosClicked.has(b)){
    if(b.tagName=='A'&&/^https?:/i.test(b.href)){var hh=new URL(b.href).hostname;if(hh!==location.hostname&&!isProv(hh))continue;}
    window.__gosClicked.add(b);b.click();return 'click';}}
  return 'wait';},

 move:function(nx,ny){x=nx;y=ny;cur.style.display='block';cur.style.transform='translate('+x+'px,'+y+'px)';var e=under();if(e&&e!==last){if(last)fire(last,'mouseout',0);fire(e,'mouseover',0);last=e;}if(e)fire(e,'mousemove',0);
  if(menu){for(var i=0;i<menu.children.length;i++){var c=menu.children[i],r=c.getBoundingClientRect();c.style.background=(x>=r.left&&x<=r.right&&y>=r.top&&y<=r.bottom)?'#1f6feb':'transparent';}}},
 click:function(){if(menu){var e0=under();var act=e0&&e0.__act;closeMenu();if(act)act();return '';}
  var e=under();if(!e)return '';fire(e,'mousedown',0);if(isInput(e)){var t=e.closest('input,textarea,select,[contenteditable]');t.focus();inp=t;fire(e,'mouseup',0);fire(e,'click',0);return 'input';}
  fire(e,'mouseup',0);if(e.click)e.click();else fire(e,'click',0);return '';},
 right:function(){closeMenu();var e=under();if(!e)return '';fire(e,'contextmenu',2);if(pk)return '';var a=e.closest('a[href]');
  menu=document.createElement('div');menu.style.cssText='position:fixed;z-index:2147483647;background:#161b22;border:1px solid #30363d;border-radius:8px;padding:6px 0;box-shadow:0 8px 24px rgba(0,0,0,.5);left:'+Math.min(x,innerWidth-200)+'px;top:'+Math.min(y,innerHeight-220)+'px';
  if(a){addItem(menu,'Open link in new tab',function(){q.push({t:'tab',u:a.href});});addItem(menu,'Download link',function(){q.push({t:'dl',u:a.href});});addItem(menu,'Copy link address',function(){var i=document.createElement('textarea');i.value=a.href;document.body.appendChild(i);i.select();document.execCommand('copy');i.remove();});}
  if(e.tagName=='IMG'&&e.src)addItem(menu,'Open image in new tab',function(){q.push({t:'tab',u:e.src});});
  addItem(menu,'Back',function(){history.back();});addItem(menu,'Forward',function(){history.forward();});addItem(menu,'Reload',function(){location.reload();});
  document.documentElement.appendChild(menu);return '';},
 getText:function(){return inp?(inp.isContentEditable?inp.innerText:(inp.value||'')):'';},
 setText:function(v){if(!inp)return;if(inp.isContentEditable){inp.innerText=v;}else{var d=Object.getOwnPropertyDescriptor(inp.tagName=='TEXTAREA'?HTMLTextAreaElement.prototype:HTMLInputElement.prototype,'value');if(d&&d.set)d.set.call(inp,v);else inp.value=v;}inp.dispatchEvent(new Event('input',{bubbles:true}));inp.dispatchEvent(new Event('change',{bubbles:true}));},
 submit:function(){if(!inp)return;inp.focus();['keydown','keypress','keyup'].forEach(function(t){inp.dispatchEvent(new KeyboardEvent(t,{key:'Enter',code:'Enter',keyCode:13,which:13,bubbles:true}));});if(inp.form){if(inp.form.requestSubmit)inp.form.requestSubmit();else inp.form.submit();}},
 scroll:function(dy){var e=scrollable(under());if(e)e.scrollTop+=dy;else window.scrollBy(0,dy);},
 drain:function(){var r=JSON.stringify(q);q=[];return r;}
};})();";
}
