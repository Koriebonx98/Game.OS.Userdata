using System;
using System.Runtime.InteropServices;

namespace GameLauncher.Services;

/// <summary>
/// Polls XInput controller state on Windows and fires button-press callbacks
/// with latch-based repeat prevention (one callback per press until release).
/// Supports D-pad, left stick (with dead-zone), face buttons (A / B / X / Y),
/// shoulder bumpers (LB / RB), analog triggers (LT / RT), Back (Select),
/// the right stick, Start, Guide (Home/Xbox) and Share buttons.
/// All calls are safe to make on non-Windows — they become no-ops.
/// </summary>
internal sealed class XInputService
{
    // ── XInput button bitmasks ────────────────────────────────────────────────
    private const ushort DpadUpMask    = 0x0001;
    private const ushort DpadDownMask  = 0x0002;
    private const ushort DpadLeftMask  = 0x0004;
    private const ushort DpadRightMask = 0x0008;
    private const ushort StartMask     = 0x0010;
    private const ushort BackMask      = 0x0020;
    private const ushort LbMask        = 0x0100;
    private const ushort RbMask        = 0x0200;
    private const ushort RightThumbMask = 0x0080;
    /// <summary>Guide/Home/Xbox button — bit 0x0400 in the extended XInputGetStateEx state.</summary>
    private const ushort GuideMask     = 0x0400;
    private const ushort ButtonAMask   = 0x1000;
    private const ushort ButtonBMask   = 0x2000;
    private const ushort ButtonXMask   = 0x4000;
    private const ushort ButtonYMask   = 0x8000;

    // Left/right stick dead-zones (≈ 25 % of the signed 16-bit full range 32767)
    private const short StickDeadZone = 8000;

    // Analog trigger digital threshold (XInput recommended value: 30 of 255)
    private const byte TriggerThreshold = 30;

    // ── Callbacks ─────────────────────────────────────────────────────────────

    /// <summary>D-pad Up or left/right-stick tilted upward.</summary>
    public Action? OnUp { get; set; }
    /// <summary>D-pad Down or left/right-stick tilted downward.</summary>
    public Action? OnDown { get; set; }
    /// <summary>D-pad Left or left/right-stick tilted left.</summary>
    public Action? OnLeft { get; set; }
    /// <summary>D-pad Right or left/right-stick tilted right.</summary>
    public Action? OnRight { get; set; }
    /// <summary>A button (cross / confirm on PlayStation).</summary>
    public Action? OnButtonA { get; set; }
    /// <summary>B button (circle / back on PlayStation).</summary>
    public Action? OnButtonB { get; set; }
    /// <summary>X button (square / secondary action on PlayStation).</summary>
    public Action? OnButtonX { get; set; }
    /// <summary>Y button (triangle / tertiary action on PlayStation).</summary>
    public Action? OnButtonY { get; set; }
    /// <summary>Right stick pressed in (R3).</summary>
    public Action? OnRightStickClick { get; set; }
    /// <summary>Back / Select / View button.</summary>
    public Action? OnBack { get; set; }
    /// <summary>Left Bumper / L1 — previous tab or page.</summary>
    public Action? OnLb { get; set; }
    /// <summary>Right Bumper / R1 — next tab or page.</summary>
    public Action? OnRb { get; set; }
    /// <summary>Left Trigger / L2 — fires as a digital button once the trigger exceeds the threshold.</summary>
    public Action? OnLt { get; set; }
    /// <summary>Right Trigger / R2 — fires as a digital button once the trigger exceeds the threshold.</summary>
    public Action? OnRt { get; set; }
    /// <summary>Start / Options / Menu button — opens the quick menu.</summary>
    public Action? OnStart { get; set; }
    /// <summary>When this returns true the right stick is not used for navigation; its vertical tilt goes to <see cref="OnRightStickY"/> instead.</summary>
    public Func<bool>? CaptureRightStick { get; set; }
    /// <summary>Receives the right stick's vertical tilt (-1..1, dead zone applied, up positive) on every poll while captured.</summary>
    public Action<double>? OnRightStickY { get; set; }
    /// <summary>
    /// Guide / Home / Xbox button — opens the quick guide menu.
    /// Detected via the undocumented XInputGetStateEx (xinput1_4.dll ordinal 100).
    /// Falls back to no-op if the DLL is unavailable.
    /// </summary>
    public Action? OnGuide { get; set; }
    /// <summary>Guide held for about 0.7 s (the power menu).</summary>
    public Action? OnGuideHold { get; set; }
    /// <summary>Start + Select (Back) pressed together — the only input accepted while Game OS is blocked.</summary>
    public Action? OnStartSelect { get; set; }
    /// <summary>
    /// When this returns true another app has the screen: every input except Start + Select is ignored
    /// so Game OS never reacts to a controller that belongs to the app on top.
    /// </summary>
    public Func<bool>? IsBlocked { get; set; }
    /// <summary>
    /// Share button (Xbox Series X/S).  Triggers a Win+Alt+PrintScreen screenshot.
    /// Mapped from the Back+Start combo on older controllers where a dedicated Share
    /// button is not present; on controllers that report it via XInputGetStateEx it
    /// fires directly.
    /// </summary>
    public Action? OnShare { get; set; }
    /// <summary>Share held for about a second: starts or stops screen recording.</summary>
    public Action? OnShareHold { get; set; }
    private DateTime _shareDownAt;
    private bool _shareHeld, _shareHoldFired;
    private static readonly TimeSpan ShareHoldTime = TimeSpan.FromMilliseconds(800);

    /// <summary>Back + Y stands in for the Share button, which XInput does not report: a tap is a screenshot, a hold toggles recording.</summary>
    private bool ProcessShare(ushort b)
    {
        bool down = (b & BackMask) != 0 && (b & ButtonYMask) != 0 && (b & StartMask) == 0;
        if (down)
        {
            if (!_shareHeld) { _shareHeld = true; _shareHoldFired = false; _shareDownAt = DateTime.UtcNow; }
            else if (!_shareHoldFired && DateTime.UtcNow - _shareDownAt >= ShareHoldTime) { _shareHoldFired = true; OnShareHold?.Invoke(); }
            return true;
        }
        if (_shareHeld)
        {
            _shareHeld = false;
            if (!_shareHoldFired) OnShare?.Invoke();
            _shareHoldFired = false;
            _latchedButtons = b;
        }
        return false;
    }

    // ── Internal latch state ──────────────────────────────────────────────────
    private ushort _latchedButtons;
    private bool   _stickUpLatched;
    private bool   _stickDownLatched;
    private bool   _stickLeftLatched;
    private bool   _stickRightLatched;
    private bool   _rstickUpLatched;
    private bool   _rstickDownLatched;
    private bool   _rstickLeftLatched;
    private bool   _rstickRightLatched;
    private bool   _ltLatched;
    private bool   _rtLatched;
    private bool   _guideLatched;
    private long   _guideDownAt;
    private bool   _guideHoldFired;
    private bool   _comboLatched;

    /// <summary>Slot (0–3) of the controller currently being polled, or -1 when none is connected.</summary>
    public int ConnectedIndex => _connectedIndex;
    private int    _connectedIndex  = -1;   // cached slot of the connected controller
    private bool   _xinputAvailable = true; // set false if xinput1_4.dll is missing
    private bool   _xinputExAvailable = true; // set false if xinput9_1_0.dll ordinal 100 is missing

    // ── Public API ────────────────────────────────────────────────────────────

    /// <summary>
    /// Scans for a connected XInput controller and fires callbacks for each
    /// button that transitions from released → pressed since the last call.
    /// Must be invoked on the UI thread (typically from a DispatcherTimer tick).
    /// </summary>
    public void Poll()
    {
        if (!OperatingSystem.IsWindows() || !_xinputAvailable) return;

        try
        {
            // Re-scan controller slots when none is cached as connected
            if (_connectedIndex < 0)
            {
                for (int i = 0; i < 4; i++)
                {
                    if (NativeMethods.XInputGetState((uint)i, out _) == 0)
                    {
                        _connectedIndex = i;
                        break;
                    }
                }
            }

            if (_connectedIndex < 0) { ResetLatches(); return; }

            // Use extended state reader so we can detect the Guide button.
            uint result;
            NativeMethods.XINPUT_STATE state;
            if (_xinputExAvailable)
            {
                try
                {
                    result = NativeMethods.XInputGetStateEx((uint)_connectedIndex, out state);
                }
                catch
                {
                    _xinputExAvailable = false;
                    result = NativeMethods.XInputGetState((uint)_connectedIndex, out state);
                }
            }
            else
            {
                result = NativeMethods.XInputGetState((uint)_connectedIndex, out state);
            }

            if (result != 0)
            {
                // Controller disconnected — clear cached slot and latches
                _connectedIndex = -1;
                ResetLatches();
                return;
            }

            ProcessGamepad(state.Gamepad);
        }
        catch (DllNotFoundException)
        {
            // xinput1_4.dll not present (very old Windows) — disable permanently
            _xinputAvailable = false;
        }
        catch
        {
            // Ignore transient failures and try again next tick
        }
    }

    // ── Private helpers ───────────────────────────────────────────────────────

    private void ProcessGamepad(NativeMethods.XINPUT_GAMEPAD gp)
    {
        ushort b = gp.wButtons;

        // Guide is handled first so it works regardless of IsBlocked (game running / launcher unfocused).
        // Guide always opens the Game OS quick menu, including while split screen / other services run.
        bool guideDown = (b & GuideMask) != 0;
        if (guideDown)
        {
            if (!_guideLatched) { _guideDownAt = Environment.TickCount64; _guideHoldFired = false; }
            FireStick(true, ref _guideLatched, OnGuide);
            if (!_guideHoldFired && Environment.TickCount64 - _guideDownAt >= 700)
            {
                _guideHoldFired = true;
                OnGuideHold?.Invoke();
            }
            _latchedButtons = b;
            return;
        }
        _guideLatched = false;
        _guideHoldFired = false;

        // Share works over a running game too; the buttons of the chord are swallowed while it is held.
        if (ProcessShare(b))
        {
            _latchedButtons = b;
            return;
        }

        bool comboDown = (b & StartMask) != 0 && (b & BackMask) != 0;
        FireStick(comboDown, ref _comboLatched, OnStartSelect);

        if (comboDown || _comboLatched)
        {
            // Keep the latches in sync so releasing the combo does not fire a stray Back / button press.
            _latchedButtons = (ushort)(b & (BackMask | StartMask | _latchedButtons));
            return;
        }

        if (IsBlocked?.Invoke() == true)
        {
            // Latch whatever is held so nothing fires the moment Game OS becomes active again.
            _latchedButtons = b;
            return;
        }

        // Digital buttons (bitmask-based)
        Fire(b, DpadUpMask,    ref _latchedButtons, OnUp);
        Fire(b, DpadDownMask,  ref _latchedButtons, OnDown);
        Fire(b, DpadLeftMask,  ref _latchedButtons, OnLeft);
        Fire(b, DpadRightMask, ref _latchedButtons, OnRight);
        Fire(b, ButtonAMask,   ref _latchedButtons, OnButtonA);
        Fire(b, ButtonBMask,   ref _latchedButtons, OnButtonB);
        Fire(b, ButtonXMask,   ref _latchedButtons, OnButtonX);
        Fire(b, ButtonYMask,   ref _latchedButtons, OnButtonY);
        Fire(b, BackMask,      ref _latchedButtons, OnBack);
        Fire(b, LbMask,        ref _latchedButtons, OnLb);
        Fire(b, RbMask,        ref _latchedButtons, OnRb);
        Fire(b, RightThumbMask, ref _latchedButtons, OnRightStickClick);
        // Start passes through to games untouched: the IsBlocked check above already returns early
        // whenever a game or another app has the controller.
        Fire(b, StartMask,     ref _latchedButtons, OnStart);


        // Left stick — treated identically to the D-pad
        FireStick(gp.sThumbLY >  StickDeadZone, ref _stickUpLatched,    OnUp);
        FireStick(gp.sThumbLY < -StickDeadZone, ref _stickDownLatched,  OnDown);
        FireStick(gp.sThumbLX < -StickDeadZone, ref _stickLeftLatched,  OnLeft);
        FireStick(gp.sThumbLX >  StickDeadZone, ref _stickRightLatched, OnRight);

        // Right stick — navigation, unless a player claims it for volume
        if (CaptureRightStick?.Invoke() == true)
        {
            _rstickUpLatched = _rstickDownLatched = _rstickLeftLatched = _rstickRightLatched = false;
            double tilt = Math.Abs((int)gp.sThumbRY) > StickDeadZone ? gp.sThumbRY / 32767.0 : 0;
            OnRightStickY?.Invoke(tilt);
        }
        else
        {
            FireStick(gp.sThumbRY >  StickDeadZone, ref _rstickUpLatched,    OnUp);
            FireStick(gp.sThumbRY < -StickDeadZone, ref _rstickDownLatched,  OnDown);
            FireStick(gp.sThumbRX < -StickDeadZone, ref _rstickLeftLatched,  OnLeft);
            FireStick(gp.sThumbRX >  StickDeadZone, ref _rstickRightLatched, OnRight);
        }

        // Analog triggers as digital buttons (threshold = 30 / 255)
        FireStick(gp.bLeftTrigger  >= TriggerThreshold, ref _ltLatched, OnLt);
        FireStick(gp.bRightTrigger >= TriggerThreshold, ref _rtLatched, OnRt);
    }

    /// <summary>
    /// Fires <paramref name="action"/> once when <paramref name="mask"/> bit
    /// transitions from clear to set in <paramref name="current"/>, then latches
    /// until the button is released.
    /// </summary>
    private static void Fire(ushort current, ushort mask, ref ushort latched, Action? action)
    {
        bool isDown = (current & mask) != 0;
        if (isDown && (latched & mask) == 0)
        {
            latched |= mask;
            action?.Invoke();
        }
        else if (!isDown)
        {
            latched &= (ushort)~mask;
        }
    }

    private static void FireStick(bool isDown, ref bool latched, Action? action)
    {
        if (isDown && !latched) { latched = true; action?.Invoke(); }
        else if (!isDown) latched = false;
    }

    private void ResetLatches()
    {
        _latchedButtons    = 0;
        _stickUpLatched    = false;
        _stickDownLatched  = false;
        _stickLeftLatched  = false;
        _stickRightLatched = false;
        _rstickUpLatched   = false;
        _rstickDownLatched = false;
        _rstickLeftLatched = false;
        _rstickRightLatched = false;
        _ltLatched         = false;
        _rtLatched         = false;
        _guideLatched      = false;
        _comboLatched      = false;
    }
}
