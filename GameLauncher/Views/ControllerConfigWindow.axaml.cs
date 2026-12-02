using System;
using System.Collections.Generic;
using System.Linq;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Threading;
using Avalonia.VisualTree;
using GameLauncher.Services;
using GameLauncher.ViewModels;

namespace GameLauncher.Views;

public partial class ControllerConfigWindow : Window
{
    private readonly XInputService _pad = new();
    private readonly DispatcherTimer _padTimer = new() { Interval = TimeSpan.FromMilliseconds(100) };
    private bool _modifierOnlyPending;

    public ControllerConfigWindow()
    {
        InitializeComponent();
        WirePad();
        DataContextChanged += (_, _) =>
        {
            if (DataContext is ControllerConfigViewModel vm) vm.FocusRequested += OnFocusRequested;
        };
        Opened += (_, _) => { _padTimer.Start(); OnFocusRequested("PressSlot"); };
        Closed += (_, _) => _padTimer.Stop();
        AddHandler(KeyDownEvent, OnWindowKeyDown, RoutingStrategies.Tunnel);
        AddHandler(KeyUpEvent, OnWindowKeyUp, RoutingStrategies.Tunnel);
    }

    private ControllerConfigViewModel? Vm => DataContext as ControllerConfigViewModel;

    // ── Controller (XInput) → focus navigation, so the whole screen works with a pad ──
    private void WirePad()
    {
        _pad.IsBlocked = () => !IsActive;
        _pad.OnUp    = () => MoveFocus(NavigationDirection.Up);
        _pad.OnDown  = () => MoveFocus(NavigationDirection.Down);
        _pad.OnLeft  = () => MoveFocus(NavigationDirection.Left);
        _pad.OnRight = () => MoveFocus(NavigationDirection.Right);
        _pad.OnButtonA = ActivateFocused;
        _pad.OnButtonB = Back;
        _pad.OnBack    = Back;
        _pad.OnButtonX = () => Vm?.ClearSelected();
        _pad.OnButtonY = () => { if (Vm is { IsPickerOpen: false } vm) vm.SaveProfileCommand.Execute(null); };
        _pad.OnLb = () => Vm?.CycleCategory(-1);
        _pad.OnRb = () => Vm?.CycleCategory(1);
        _padTimer.Tick += (_, _) => _pad.Poll();
    }

    private void Back()
    {
        var vm = Vm;
        if (vm == null) return;
        if (vm.IsListening) vm.CancelListeningCommand.Execute(null);
        else if (vm.IsPickerOpen) vm.ClosePicker();
        else vm.CloseCommand.Execute(null);
    }

    private void MoveFocus(NavigationDirection dir)
    {
        if (FocusManager?.GetFocusedElement() is not InputElement focused) { OnFocusRequested("PressSlot"); return; }
        if (Vm?.IsListening == true) return;
        var key = dir switch { NavigationDirection.Up => Key.Up, NavigationDirection.Down => Key.Down, NavigationDirection.Left => Key.Left, _ => Key.Right };
        // The window's directional (XY) focus handles arrow keys, so the pad just sends them.
        focused.RaiseEvent(new KeyEventArgs { RoutedEvent = KeyDownEvent, Key = key, Source = focused });
    }

    private void ActivateFocused()
    {
        if (Vm?.IsListening == true) return;
        if (FocusManager?.GetFocusedElement() is Button b && b.IsEffectivelyEnabled && b.Command?.CanExecute(b.CommandParameter) == true)
            b.Command.Execute(b.CommandParameter);
    }

    private void OnFocusRequested(string target)
    {
        Dispatcher.UIThread.Post(() =>
        {
            Control? c = target switch
            {
                "PickerFirst" => this.GetVisualDescendants().OfType<Button>().FirstOrDefault(x => x.Classes.Contains("tile") && x.IsEffectivelyVisible),
                "Window" => this,
                _ => this.FindControl<Button>(target),
            };
            c?.Focus(NavigationMethod.Directional);
        }, DispatcherPriority.Background);
    }

    // ── Keyboard: capture a key/combo while the picker is "listening" ──
    private void OnWindowKeyDown(object? sender, KeyEventArgs e)
    {
        var vm = Vm;
        if (vm == null) return;
        if (vm.IsListening)
        {
            e.Handled = true;
            if (e.Key == Key.Escape) { vm.CancelListeningCommand.Execute(null); return; }
            if (IsModifierKey(e.Key)) { _modifierOnlyPending = true; return; }
            _modifierOnlyPending = false;
            var name = KeyName(e.Key);
            if (name != null) vm.CaptureKey(name, Modifiers(e.KeyModifiers));
            return;
        }
        if (e.Key == Key.Escape && vm.IsPickerOpen) { vm.ClosePicker(); e.Handled = true; }
    }

    private void OnWindowKeyUp(object? sender, KeyEventArgs e)
    {
        var vm = Vm;
        if (vm is not { IsListening: true } || !_modifierOnlyPending || !IsModifierKey(e.Key)) return;
        _modifierOnlyPending = false;
        e.Handled = true;
        vm.CaptureKey(ModifierName(e.Key), "");
    }

    private static bool IsModifierKey(Key k) =>
        k is Key.LeftCtrl or Key.RightCtrl or Key.LeftShift or Key.RightShift or Key.LeftAlt or Key.RightAlt or Key.LWin or Key.RWin;

    private static string ModifierName(Key k) => k switch
    {
        Key.LeftCtrl or Key.RightCtrl => "Ctrl",
        Key.LeftShift or Key.RightShift => "Shift",
        Key.LeftAlt or Key.RightAlt => "Alt",
        _ => "Win",
    };

    private static string Modifiers(KeyModifiers m)
    {
        var parts = new List<string>();
        if (m.HasFlag(KeyModifiers.Control)) parts.Add("Ctrl");
        if (m.HasFlag(KeyModifiers.Shift)) parts.Add("Shift");
        if (m.HasFlag(KeyModifiers.Alt)) parts.Add("Alt");
        if (m.HasFlag(KeyModifiers.Meta)) parts.Add("Win");
        return string.Join("+", parts);
    }

    /// <summary>Avalonia key → the name the controller injector understands; null when unsupported.</summary>
    private static string? KeyName(Key k)
    {
        if (k >= Key.A && k <= Key.Z) return k.ToString();
        if (k >= Key.D0 && k <= Key.D9) return ((int)k - (int)Key.D0).ToString();
        if (k >= Key.NumPad0 && k <= Key.NumPad9) return "Numpad" + ((int)k - (int)Key.NumPad0);
        if (k >= Key.F1 && k <= Key.F12) return k.ToString();
        return k switch
        {
            Key.Enter => "Enter", Key.Space => "Space", Key.Tab => "Tab", Key.Back => "Backspace",
            Key.Delete => "Delete", Key.Insert => "Insert", Key.Up => "Up", Key.Down => "Down",
            Key.Left => "Left", Key.Right => "Right", Key.Home => "Home", Key.End => "End",
            Key.PageUp => "PageUp", Key.PageDown => "PageDown", Key.Snapshot => "PrintScreen",
            Key.Pause => "Pause", Key.CapsLock => "CapsLock", Key.NumLock => "NumLock", Key.Scroll => "ScrollLock",
            _ => null,
        };
    }

    /// <summary>
    /// Opens the window to create or manage controller profiles for the given game.
    /// Shows the "Default" profile on open; users can load any saved profile from the sidebar.
    /// </summary>
    public static void OpenFor(
        string platform,
        string gameTitle,
        string author,
        Window owner,
        System.Action<Models.ControllerProfile>? onProfileActivated = null)
    {
        OpenForProfile(platform, gameTitle, author, profileName: null, owner, onProfileActivated);
    }

    /// <summary>
    /// Opens the window pre-loaded with a specific named profile for editing.
    /// Falls back to the Default profile when <paramref name="profileName"/> is null or not found.
    /// </summary>
    public static void OpenForProfile(
        string platform,
        string gameTitle,
        string author,
        string? profileName,
        Window owner,
        System.Action<Models.ControllerProfile>? onProfileActivated = null)
    {
        var vm = new ControllerConfigViewModel();

        if (string.IsNullOrEmpty(profileName))
            vm.Load(platform, gameTitle, author);
        else
            vm.LoadForEdit(platform, gameTitle, author, profileName);

        var window = new ControllerConfigWindow { DataContext = vm };
        vm.OnProfileActivated = profile => onProfileActivated?.Invoke(profile);
        vm.OnClose = () => window.Close();

        // ShowDialog returns Task; fire-and-forget is intentional — the dialog
        // is self-contained and callers receive results via the callbacks above.
        _ = window.ShowDialog(owner);
    }
}
