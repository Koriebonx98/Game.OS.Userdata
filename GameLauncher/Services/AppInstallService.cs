using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using GameLauncher.Models;

namespace GameLauncher.Services
{
    /// <summary>Install record kept next to an installed app so updates know what is on disk.</summary>
    public sealed class AppInstallInfo
    {
        public string Repo { get; set; } = "";
        public string Mode { get; set; } = "";
        public string Version { get; set; } = "";
        public string SourceDir { get; set; } = "";
        public string InstalledAt { get; set; } = "";
    }

    /// <summary>
    /// Installs App Store entries that live on GitHub. "source" clones the repo, builds it and copies the result into
    /// Apps/ or Emulators/ (optionally deleting the source); "release" downloads the newest release. Kept sources let
    /// users rebuild even if the repository is taken down.
    /// </summary>
    public static class AppInstallService
    {
        public const string ModeRelease = "release";
        public const string ModeSource = "source";
        private static readonly HttpClient Http = CreateHttp();

        private static HttpClient CreateHttp()
        {
            var c = new HttpClient { Timeout = TimeSpan.FromMinutes(10) };
            c.DefaultRequestHeaders.UserAgent.ParseAdd("GameOS-Launcher/2.0");
            return c;
        }

        public static string AppsRoot()
        {
            string root = DownloadPathResolver.ResolveRoot(AppSettingsService.Load().Downloads.RootFolder);
            return Path.Combine(root, "Apps");
        }

        public static bool IsEmulator(AppStoreEntry a) =>
            a.Type.Contains("emulator", StringComparison.OrdinalIgnoreCase)
            || !string.IsNullOrWhiteSpace(a.EmulatorPlatforms);

        public static string InstallDir(AppStoreEntry a)
        {
            string root = DownloadPathResolver.ResolveRoot(AppSettingsService.Load().Downloads.RootFolder);
            string name = string.Concat(a.Name.Select(ch => Path.GetInvalidFileNameChars().Contains(ch) ? '_' : ch)).Trim();
            return Path.Combine(root, IsEmulator(a) ? "Emulators" : "Apps", name);
        }

        public static AppInstallInfo? GetInstalled(AppStoreEntry a)
        {
            try
            {
                string f = Path.Combine(InstallDir(a), "gameos-install.json");
                return File.Exists(f) ? JsonSerializer.Deserialize<AppInstallInfo>(File.ReadAllText(f)) : null;
            }
            catch { return null; }
        }

        public static bool TryParseRepo(string? url, out string owner, out string repo)
        {
            owner = repo = "";
            var m = Regex.Match(url ?? "", @"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?(?:[/?#].*)?$");
            if (!m.Success) return false;
            owner = m.Groups[1].Value; repo = m.Groups[2].Value;
            return true;
        }

        /// <summary>Installs or updates the app. Returns a one-line result for the UI.</summary>
        public static async Task<string> InstallOrUpdateAsync(AppStoreEntry app, Action<string> progress, CancellationToken ct = default)
        {
            if (!TryParseRepo(app.Url, out var owner, out var repo))
                return "This app is not hosted on GitHub — opening its page instead is the only option.";

            var settings = AppSettingsService.Load();
            string mode = settings.AppInstallMode == ModeSource ? ModeSource : ModeRelease;
            string dest = InstallDir(app);
            var existing = GetInstalled(app);
            Directory.CreateDirectory(dest);

            string? result = null;
            if (mode == ModeSource)
            {
                result = await BuildFromSourceAsync(app, owner, repo, dest, settings.KeepAppSource, existing, progress, ct);
                if (result == null)
                    progress("Source build unavailable — falling back to the latest release…");
            }
            result ??= await InstallReleaseAsync(owner, repo, dest, existing, progress, ct);
            return result;
        }

        private static async Task<string?> BuildFromSourceAsync(AppStoreEntry app, string owner, string repo, string dest,
            bool keepSource, AppInstallInfo? existing, Action<string> progress, CancellationToken ct)
        {
            if (!await Tool.ExistsAsync("git")) { progress("git is not installed."); return null; }
            string srcDir = existing?.SourceDir is { Length: > 0 } s && Directory.Exists(s)
                ? s : Path.Combine(AppsRoot(), "_source", $"{owner}_{repo}");
            string before = "";
            bool cloned = Directory.Exists(Path.Combine(srcDir, ".git"));
            if (cloned)
            {
                before = (await Tool.RunAsync("git", "rev-parse HEAD", srcDir, ct)).Out.Trim();
                progress("Checking the repository for updates…");
                var pull = await Tool.RunAsync("git", "pull --ff-only", srcDir, ct);
                if (pull.Code != 0) progress("Repository unreachable — rebuilding from the saved source.");
            }
            else
            {
                Directory.CreateDirectory(Path.GetDirectoryName(srcDir)!);
                progress("Cloning the repository…");
                var clone = await Tool.RunAsync("git", $"clone --depth 1 https://github.com/{owner}/{repo}.git \"{srcDir}\"", null, ct);
                if (clone.Code != 0) { progress("Clone failed: " + Tail(clone.Err)); return null; }
            }
            string head = (await Tool.RunAsync("git", "rev-parse HEAD", srcDir, ct)).Out.Trim();
            if (existing != null && existing.Mode == ModeSource && head == before && head == existing.Version)
                return "Already up to date (built from the latest source).";

            string build = Path.Combine(srcDir, ".gameos-build");
            if (Directory.Exists(build)) Directory.Delete(build, true);
            Directory.CreateDirectory(build);
            if (!await BuildAsync(srcDir, build, progress, ct)) return null;

            progress("Placing files…");
            CopyDir(build, dest);
            Directory.Delete(build, true);
            string? srcKept = srcDir;
            if (!keepSource) { TryDelete(srcDir); srcKept = ""; }
            Save(dest, new AppInstallInfo { Repo = $"{owner}/{repo}", Mode = ModeSource, Version = head, SourceDir = srcKept });
            return keepSource ? "Built and installed. Source kept so you can rebuild it any time."
                              : "Built and installed. Source files removed.";
        }

        private static async Task<bool> BuildAsync(string src, string outDir, Action<string> progress, CancellationToken ct)
        {
            string? sln = Directory.EnumerateFiles(src, "*.sln", SearchOption.TopDirectoryOnly).FirstOrDefault()
                ?? Directory.EnumerateFiles(src, "*.csproj", SearchOption.AllDirectories).FirstOrDefault();
            if (sln != null && await Tool.ExistsAsync("dotnet"))
            {
                progress("Building with dotnet…");
                var r = await Tool.RunAsync("dotnet", $"publish \"{sln}\" -c Release -o \"{outDir}\"", src, ct);
                if (r.Code == 0) return true;
                progress("dotnet build failed: " + Tail(r.Out + r.Err));
                return false;
            }
            if (File.Exists(Path.Combine(src, "Cargo.toml")) && await Tool.ExistsAsync("cargo"))
            {
                progress("Building with cargo…");
                var r = await Tool.RunAsync("cargo", "build --release", src, ct);
                if (r.Code != 0) { progress("cargo build failed: " + Tail(r.Err)); return false; }
                string rel = Path.Combine(src, "target", "release");
                if (!Directory.Exists(rel)) return false;
                foreach (var f in Directory.EnumerateFiles(rel).Where(f => f.EndsWith(".exe") || f.EndsWith(".dll")))
                    File.Copy(f, Path.Combine(outDir, Path.GetFileName(f)), true);
                return true;
            }
            if (File.Exists(Path.Combine(src, "package.json")) && await Tool.ExistsAsync("npm"))
            {
                progress("Building with npm…");
                var i = await Tool.RunAsync("npm", "install", src, ct);
                var b = i.Code == 0 ? await Tool.RunAsync("npm", "run build", src, ct) : i;
                if (b.Code != 0) { progress("npm build failed: " + Tail(b.Err)); return false; }
                foreach (var d in new[] { "dist", "build", "out" })
                    if (Directory.Exists(Path.Combine(src, d))) { CopyDir(Path.Combine(src, d), outDir); return true; }
                return false;
            }
            if (File.Exists(Path.Combine(src, "CMakeLists.txt")) && await Tool.ExistsAsync("cmake"))
            {
                progress("Building with cmake…");
                string bd = Path.Combine(src, ".cmake-build");
                var c = await Tool.RunAsync("cmake", $"-S . -B \"{bd}\" -DCMAKE_BUILD_TYPE=Release", src, ct);
                var b = c.Code == 0 ? await Tool.RunAsync("cmake", $"--build \"{bd}\" --config Release", src, ct) : c;
                if (b.Code != 0) { progress("cmake build failed: " + Tail(b.Err)); return false; }
                foreach (var f in Directory.EnumerateFiles(bd, "*.exe", SearchOption.AllDirectories).Where(f => !f.Contains("CMakeFiles")))
                    File.Copy(f, Path.Combine(outDir, Path.GetFileName(f)), true);
                return Directory.EnumerateFiles(outDir).Any();
            }
            progress("No supported build system (dotnet, cargo, npm, cmake) found.");
            return false;
        }

        private static async Task<string> InstallReleaseAsync(string owner, string repo, string dest, AppInstallInfo? existing,
            Action<string> progress, CancellationToken ct)
        {
            progress("Looking up the latest release…");
            using var resp = await Http.GetAsync($"https://api.github.com/repos/{owner}/{repo}/releases/latest", ct);
            if (!resp.IsSuccessStatusCode)
                return existing != null ? "Could not reach GitHub; the installed copy is unchanged."
                                        : $"No release found (HTTP {(int)resp.StatusCode}). Switch to \"Build from source\" in Settings.";
            using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync(ct));
            string tag = doc.RootElement.GetProperty("tag_name").GetString() ?? "";
            if (existing != null && existing.Mode == ModeRelease && existing.Version == tag)
                return $"Already up to date ({tag}).";

            var assets = doc.RootElement.GetProperty("assets").EnumerateArray()
                .Select(a => (Name: a.GetProperty("name").GetString() ?? "", Url: a.GetProperty("browser_download_url").GetString() ?? ""))
                .Where(a => a.Url.StartsWith("https://") && !Regex.IsMatch(a.Name, @"(linux|mac|osx|android|arm64|\.deb|\.rpm|\.dmg|\.AppImage|\.sha|\.sig)", RegexOptions.IgnoreCase))
                .ToList();
            var pick = assets.OrderByDescending(a => Score(a.Name)).FirstOrDefault();
            if (pick.Url == null) return "The latest release has no Windows download.";

            progress($"Downloading {pick.Name}…");
            string tmp = Path.Combine(Path.GetTempPath(), "gameos-" + Guid.NewGuid().ToString("N") + Path.GetExtension(pick.Name));
            try
            {
                await using (var fs = File.Create(tmp))
                {
                    using var dl = await Http.GetAsync(pick.Url, HttpCompletionOption.ResponseHeadersRead, ct);
                    dl.EnsureSuccessStatusCode();
                    await (await dl.Content.ReadAsStreamAsync(ct)).CopyToAsync(fs, ct);
                }
                if (pick.Name.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
                {
                    progress("Extracting…");
                    ZipFile.ExtractToDirectory(tmp, dest, true);
                }
                else File.Copy(tmp, Path.Combine(dest, pick.Name), true);
            }
            finally { TryDelete(tmp); }
            Save(dest, new AppInstallInfo { Repo = $"{owner}/{repo}", Mode = ModeRelease, Version = tag });
            return $"Installed {tag}.";
        }

        private static int Score(string name)
        {
            string n = name.ToLowerInvariant();
            int s = 0;
            if (n.Contains("win")) s += 4;
            if (n.EndsWith(".zip")) s += 3;
            if (n.EndsWith(".exe")) s += 2;
            if (n.Contains("x64") || n.Contains("x86_64") || n.Contains("amd64")) s += 1;
            return s;
        }

        private static void Save(string dest, AppInstallInfo info)
        {
            info.InstalledAt = DateTime.UtcNow.ToString("o");
            File.WriteAllText(Path.Combine(dest, "gameos-install.json"), JsonSerializer.Serialize(info));
        }

        private static void CopyDir(string from, string to)
        {
            Directory.CreateDirectory(to);
            foreach (var d in Directory.EnumerateDirectories(from, "*", SearchOption.AllDirectories))
                Directory.CreateDirectory(Path.Combine(to, Path.GetRelativePath(from, d)));
            foreach (var f in Directory.EnumerateFiles(from, "*", SearchOption.AllDirectories))
                File.Copy(f, Path.Combine(to, Path.GetRelativePath(from, f)), true);
        }

        // Git marks pack files read-only, which blocks a plain recursive delete on Windows.
        private static void TryDelete(string path)
        {
            try
            {
                if (File.Exists(path)) { File.Delete(path); return; }
                foreach (var f in Directory.EnumerateFiles(path, "*", SearchOption.AllDirectories))
                    File.SetAttributes(f, FileAttributes.Normal);
                Directory.Delete(path, true);
            }
            catch { }
        }

        private static string Tail(string s)
        {
            var lines = s.Split('\n', StringSplitOptions.RemoveEmptyEntries);
            return string.Join(" ", lines.TakeLast(3)).Trim();
        }

        private static class Tool
        {
            public static async Task<bool> ExistsAsync(string exe)
            {
                try { return (await RunAsync(exe, "--version", null, default)).Code == 0; }
                catch { return false; }
            }

            public static async Task<(int Code, string Out, string Err)> RunAsync(string exe, string args, string? dir, CancellationToken ct)
            {
                var psi = new ProcessStartInfo(exe, args)
                {
                    RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true,
                };
                if (dir != null) psi.WorkingDirectory = dir;
                using var p = Process.Start(psi) ?? throw new InvalidOperationException("Could not start " + exe);
                var o = p.StandardOutput.ReadToEndAsync(ct);
                var e = p.StandardError.ReadToEndAsync(ct);
                await p.WaitForExitAsync(ct);
                return (p.ExitCode, await o, await e);
            }
        }
    }
}
