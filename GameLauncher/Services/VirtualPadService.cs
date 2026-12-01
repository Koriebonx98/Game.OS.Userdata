using System;
using System.Collections.Concurrent;
using System.Linq;
using System.Threading;
using Nefarius.ViGEm.Client;
using Nefarius.ViGEm.Client.Targets;
using Nefarius.ViGEm.Client.Targets.Xbox360;

namespace GameLauncher.Services
{
    /// <summary>
    /// Turns remote players' controller input (from the stream viewer page) into virtual Xbox 360 controllers on this PC,
    /// so a friend can play as player 2 of the game running here. Needs the ViGEmBus driver; without it
    /// <see cref="Status"/> says so and input is ignored.
    /// </summary>
    public static class VirtualPadService
    {
        public const int MaxGuests = 3;
        static readonly object Gate = new();
        static ViGEmClient? _client;
        static readonly ConcurrentDictionary<string, Guest> Guests = new();
        static Timer? _sweeper;

        sealed class Guest { public IXbox360Controller Pad = null!; public long Seen; }

        public static string Status { get; private set; } = "";
        public static int ActiveGuests => Guests.Count;

        /// <summary>Applies a guest's state, creating their virtual controller on first use. Returns false when it can't (no driver, or all slots taken).</summary>
        public static bool Apply(string guestId, PadState s)
        {
            if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(guestId) || guestId.Length > 64) return false;
            try
            {
                if (!Guests.TryGetValue(guestId, out var g))
                {
                    lock (Gate)
                    {
                        if (!Guests.TryGetValue(guestId, out g))
                        {
                            if (Guests.Count >= MaxGuests) { Status = "All guest controller slots are in use."; return false; }
                            _client ??= new ViGEmClient();
                            var pad = _client.CreateXbox360Controller();
                            pad.AutoSubmitReport = false;
                            pad.Connect();
                            g = new Guest { Pad = pad };
                            Guests[guestId] = g;
                            _sweeper ??= new Timer(_ => Sweep(), null, 5000, 5000);
                            Status = $"{Guests.Count} guest controller(s) connected.";
                        }
                    }
                }
                g.Seen = Environment.TickCount64;
                var p = g.Pad;
                void Btn(Xbox360Button b, ushort bit) => p.SetButtonState(b, (s.Buttons & bit) != 0);
                Btn(Xbox360Button.Up, PadState.Up); Btn(Xbox360Button.Down, PadState.Down); Btn(Xbox360Button.Left, PadState.Left); Btn(Xbox360Button.Right, PadState.Right);
                Btn(Xbox360Button.Start, PadState.Start); Btn(Xbox360Button.Back, PadState.Back);
                Btn(Xbox360Button.LeftThumb, PadState.LeftThumb); Btn(Xbox360Button.RightThumb, PadState.RightThumb);
                Btn(Xbox360Button.LeftShoulder, PadState.LeftShoulder); Btn(Xbox360Button.RightShoulder, PadState.RightShoulder);
                Btn(Xbox360Button.A, PadState.A); Btn(Xbox360Button.B, PadState.B); Btn(Xbox360Button.X, PadState.X); Btn(Xbox360Button.Y, PadState.Y);
                p.SetAxisValue(Xbox360Axis.LeftThumbX, s.LX); p.SetAxisValue(Xbox360Axis.LeftThumbY, s.LY);
                p.SetAxisValue(Xbox360Axis.RightThumbX, s.RX); p.SetAxisValue(Xbox360Axis.RightThumbY, s.RY);
                p.SetSliderValue(Xbox360Slider.LeftTrigger, s.LT); p.SetSliderValue(Xbox360Slider.RightTrigger, s.RT);
                p.SubmitReport();
                return true;
            }
            catch (Exception ex)
            {
                Status = ex.GetType().Name.Contains("BusNotFound") ? "Guest controllers need the ViGEmBus driver (github.com/nefarius/ViGEmBus)." : "Guest controller failed: " + ex.Message;
                DevLogService.Log("[RemotePlay] " + Status);
                return false;
            }
        }

        static void Sweep()
        {
            long now = Environment.TickCount64;
            foreach (var kv in Guests.ToArray())
                if (now - kv.Value.Seen > 10_000 && Guests.TryRemove(kv.Key, out var g)) { try { g.Pad.Disconnect(); } catch { } }
        }

        /// <summary>Disconnects every guest controller (the party ended).</summary>
        public static void Reset()
        {
            foreach (var kv in Guests.ToArray())
                if (Guests.TryRemove(kv.Key, out var g)) { try { g.Pad.Disconnect(); } catch { } }
            Status = "";
        }
    }
}
