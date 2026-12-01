using System;
using System.Collections.Generic;
using System.Globalization;

namespace GameLauncher.Services
{
    /// <summary>One remote player's controller state as sent by the stream viewer page (Xbox layout, XInput button bits).</summary>
    public readonly record struct PadState(ushort Buttons, short LX, short LY, short RX, short RY, byte LT, byte RT)
    {
        public const ushort Up = 0x1, Down = 0x2, Left = 0x4, Right = 0x8, Start = 0x10, Back = 0x20, LeftThumb = 0x40, RightThumb = 0x80,
            LeftShoulder = 0x100, RightShoulder = 0x200, A = 0x1000, B = 0x2000, X = 0x4000, Y = 0x8000;

        /// <summary>Reads b (buttons), lx, ly, rx, ry (-32768..32767), lt, rt (0..255); bad or missing values become 0.</summary>
        public static PadState Parse(IReadOnlyDictionary<string, string> q)
        {
            int Int(string k, int min, int max)
                => q.TryGetValue(k, out var v) && int.TryParse(v, NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) ? Math.Clamp(n, min, max) : 0;
            return new PadState((ushort)Int("b", 0, ushort.MaxValue), (short)Int("lx", short.MinValue, short.MaxValue), (short)Int("ly", short.MinValue, short.MaxValue),
                (short)Int("rx", short.MinValue, short.MaxValue), (short)Int("ry", short.MinValue, short.MaxValue), (byte)Int("lt", 0, 255), (byte)Int("rt", 0, 255));
        }
    }
}
