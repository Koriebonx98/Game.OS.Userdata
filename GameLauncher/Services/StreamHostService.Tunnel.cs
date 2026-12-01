using System;
using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

namespace GameLauncher.Services
{
    /// <summary>
    /// Free public broadcast with no server to host: the PC's own stream page is exposed over HTTPS through a
    /// Cloudflare quick tunnel (no account, no cost). The website / iOS web app open the tunnel URL directly.
    /// </summary>
    public static partial class StreamHostService
    {
        private const string CloudflaredUrl =
            "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-windows-amd64.exe";
        private static Process? _tunnel;
        private static bool _publicBroadcast;

        public static bool IsPublicBroadcast => _publicBroadcast;

        /// <summary>Starts the party stream and a public HTTPS tunnel to it. Watching needs no PIN; the personal game-streaming page keeps its own PIN.</summary>
        public static async Task<string> StartPublicBroadcastAsync()
        {
            if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Broadcasting needs Windows screen capture.");
            if (_publicBroadcast && _tunnelUrl.Length > 0) return _tunnelUrl;
            var (port, _) = StartParty(false);
            try
            {
                var exe = await EnsureCloudflaredAsync();
                var url = await OpenTunnelAsync(exe, port);
                _tunnelUrl = url;
                _publicBroadcast = true;
                return url;
            }
            catch
            {
                StopPublicBroadcast();
                throw;
            }
        }

        private static string _tunnelUrl = "";

        public static void StopPublicBroadcast()
        {
            var wasPublic = _publicBroadcast || _tunnel != null;
            _publicBroadcast = false;
            _tunnelUrl = "";
            try { if (_tunnel is { HasExited: false }) _tunnel.Kill(true); } catch { }
            try { _tunnel?.Dispose(); } catch { }
            _tunnel = null;
            if (wasPublic) EndParty();
        }

        private static async Task<string> EnsureCloudflaredAsync()
        {
            var dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "GameOS", "tools");
            Directory.CreateDirectory(dir);
            var exe = Path.Combine(dir, "cloudflared.exe");
            if (File.Exists(exe) && new FileInfo(exe).Length > 1_000_000) return exe;

            using var http = new HttpClient { Timeout = TimeSpan.FromMinutes(3) };
            http.DefaultRequestHeaders.UserAgent.ParseAdd("GameOS");
            var tmp = exe + ".part";
            try
            {
                using var resp = await http.GetAsync(CloudflaredUrl, HttpCompletionOption.ResponseHeadersRead);
                resp.EnsureSuccessStatusCode();
                await using (var src = await resp.Content.ReadAsStreamAsync())
                await using (var dst = File.Create(tmp))
                    await src.CopyToAsync(dst);
                File.Move(tmp, exe, true);
            }
            catch (Exception ex)
            {
                try { File.Delete(tmp); } catch { }
                throw new InvalidOperationException("Could not download the free tunnel helper (" + ex.Message + ").");
            }
            return exe;
        }

        private static async Task<string> OpenTunnelAsync(string exe, int port)
        {
            var psi = new ProcessStartInfo(exe, $"tunnel --url http://127.0.0.1:{port} --no-autoupdate")
            {
                UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardError = true, RedirectStandardOutput = true,
            };
            var p = Process.Start(psi) ?? throw new InvalidOperationException("Could not start the tunnel helper.");
            _tunnel = p;
            var tcs = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
            var rx = new Regex(@"https://[a-z0-9-]+\.trycloudflare\.com", RegexOptions.IgnoreCase);
            void OnLine(object? _, DataReceivedEventArgs e)
            {
                if (e.Data == null) return;
                var m = rx.Match(e.Data);
                if (m.Success) tcs.TrySetResult(m.Value);
            }
            p.ErrorDataReceived += OnLine;
            p.OutputDataReceived += OnLine;
            p.BeginErrorReadLine();
            p.BeginOutputReadLine();
            p.EnableRaisingEvents = true;
            p.Exited += (_, _) => tcs.TrySetException(new InvalidOperationException("The tunnel helper stopped unexpectedly."));

            var done = await Task.WhenAny(tcs.Task, Task.Delay(TimeSpan.FromSeconds(30)));
            if (done != tcs.Task) throw new InvalidOperationException("The public tunnel did not come up (check your internet connection).");
            return await tcs.Task;
        }
    }
}
