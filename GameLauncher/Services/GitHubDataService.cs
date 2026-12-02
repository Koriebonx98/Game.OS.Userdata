using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;
using GameLauncher.Models;

namespace GameLauncher.Services
{
    /// <summary>
    /// Direct GitHub API client for Game.OS user data.
    ///
    /// Mirrors the JavaScript helpers in script.js:
    ///   githubRead()           → <see cref="ReadFileAsync{T}"/>
    ///   githubWrite()          → <see cref="WriteFileAsync"/>
    ///   hashPassword()         → <see cref="HashPassword"/>
    ///   verifyAccountGitHub()  → <see cref="VerifyLoginAsync"/>
    ///   createAccountGitHub()  → <see cref="CreateAccountAsync"/>
    ///
    /// Token resolution (same priority as the web frontend):
    ///   1. GAMEOS_GITHUB_TOKEN environment variable (developer / CI override)
    ///   2. gameos-token.dat alongside the executable, XOR-encoded with key
    ///      "GameOS_KEY" — injected at build time by build-csharp-launcher.yml
    ///      using the same encoding as deploy.yml uses for GITHUB_TOKEN_ENCODED
    ///      in script.js.  The empty placeholder is committed to the repo.
    ///
    /// Other configuration (via environment variables):
    ///   GAMEOS_DATA_REPO_OWNER  – GitHub account that owns the private data repo
    ///                             (default: Koriebonx98)
    ///   GAMEOS_DATA_REPO_NAME   – repository name for user data
    ///                             (default: Game.OS.Private.Data)
    /// </summary>
    public sealed class GitHubDataService : IDisposable
    {
        // ── Configuration ─────────────────────────────────────────────────────
        public static readonly string DataRepoOwner =
            Environment.GetEnvironmentVariable("GAMEOS_DATA_REPO_OWNER") ?? "Koriebonx98";

        public static readonly string DataRepoName =
            Environment.GetEnvironmentVariable("GAMEOS_DATA_REPO_NAME") ?? "Game.OS.Private.Data";

        /// <summary>
        /// Resolved GitHub PAT.  Uses the same priority order as the web frontend:
        /// env var override → bundled gameos-token.dat → null (no auth, public repos only).
        /// </summary>
        public static readonly string? GitHubToken = ResolveGitHubToken();

        /// <summary>
        /// Resolve the GitHub PAT.
        /// Priority:
        ///   1. GAMEOS_GITHUB_TOKEN environment variable (developer / CI override)
        ///   2. gameos-token.dat in the application directory, XOR-decoded with key
        ///      "GameOS_KEY" — the same encoding used by GITHUB_TOKEN_ENCODED in
        ///      script.js and injected by the deploy / build workflows.
        /// </summary>
        private static string? ResolveGitHubToken()
        {
            // 1. Environment variable (developer or CI override)
            var envToken = Environment.GetEnvironmentVariable("GAMEOS_GITHUB_TOKEN");
            if (!string.IsNullOrEmpty(envToken)) return envToken;

            // 2. Bundled token file injected at build/publish time
            //    (mirrors GITHUB_TOKEN_ENCODED = '...' in script.js)
            //    Also checks the current working directory so that running from Visual Studio
            //    (where the working directory is the project folder) picks up the file.
            var candidateDirs = new[]
            {
                AppContext.BaseDirectory,
                System.Environment.CurrentDirectory,
            };

            foreach (var dir in candidateDirs)
            {
                try
                {
                    var tokenFile = System.IO.Path.Combine(dir, "gameos-token.dat");
                    if (System.IO.File.Exists(tokenFile))
                    {
                        var encoded = System.IO.File.ReadAllText(tokenFile).Trim();
                        if (!string.IsNullOrEmpty(encoded))
                        {
                            var decoded = DecodeXorToken(encoded);
                            if (decoded != null)
                                return decoded;
                        }
                    }
                }
                catch (Exception ex) when (
                    ex is System.IO.IOException or
                    UnauthorizedAccessException or
                    System.IO.DirectoryNotFoundException)
                {
                    System.Diagnostics.Debug.WriteLine(
                        $"[GitHubDataService] Could not read gameos-token.dat in {dir}: {ex.Message}");
                }
            }

            return null;
        }

        /// <summary>
        /// XOR-decode a token encoded with key "GameOS_KEY".
        /// Exactly reverses the encoding used by deploy.yml and build-csharp-launcher.yml,
        /// and mirrors the JavaScript decoder in script.js:
        ///   bytes.map((h, i) => String.fromCharCode(parseInt(h, 16) ^ key.charCodeAt(i % key.length)))
        /// Returns null if the hex string is malformed (odd length or invalid characters).
        /// </summary>
        private static string? DecodeXorToken(string xorHex)
        {
            const string key = "GameOS_KEY";
            if (xorHex.Length % 2 != 0)
            {
                System.Diagnostics.Debug.WriteLine(
                    "[GitHubDataService] gameos-token.dat contains an odd-length hex string — " +
                    "the file may be corrupted or only partially written.");
                return null;
            }
            try
            {
                var sb = new StringBuilder(xorHex.Length / 2);
                for (int i = 0; i < xorHex.Length; i += 2)
                {
                    var b = Convert.ToByte(xorHex.Substring(i, 2), 16);
                    sb.Append((char)(b ^ key[(i / 2) % key.Length]));
                }
                return sb.ToString();
            }
            catch (FormatException ex)
            {
                System.Diagnostics.Debug.WriteLine(
                    $"[GitHubDataService] gameos-token.dat contains invalid hex data: {ex.Message}");
                return null;
            }
        }

        private readonly HttpClient _http;

        private static readonly JsonSerializerOptions _jsonOpts = new()
        {
            PropertyNameCaseInsensitive = true,
            WriteIndented               = true,
        };

        public GitHubDataService()
            : this(null)
        {
        }

        internal GitHubDataService(HttpClient? http)
        {
            _http = http ?? new HttpClient();
            ConfigureHttpClient(_http);
        }

        private static void ConfigureHttpClient(HttpClient http)
        {
            if (http.DefaultRequestHeaders.UserAgent.Count == 0)
                http.DefaultRequestHeaders.UserAgent.ParseAdd("GameOS-Launcher/2.0");

            if (!http.DefaultRequestHeaders.Accept.Any(h => h.MediaType == "application/vnd.github+json"))
                http.DefaultRequestHeaders.Accept.ParseAdd("application/vnd.github+json");

            if (!http.DefaultRequestHeaders.Contains("X-GitHub-Api-Version"))
                http.DefaultRequestHeaders.Add("X-GitHub-Api-Version", "2022-11-28");

            if (!string.IsNullOrEmpty(GitHubToken) && http.DefaultRequestHeaders.Authorization == null)
                http.DefaultRequestHeaders.Authorization =
                    new AuthenticationHeaderValue("Bearer", GitHubToken);
        }

        // ── Password hashing ──────────────────────────────────────────────────
        /// <summary>
        /// Hash a password using PBKDF2-SHA256 with 100,000 iterations.
        /// Exactly matches <c>hashPassword(password, username)</c> in script.js.
        /// Salt is <c>{username_lower}:gameos</c>, output is 32-byte hex string.
        /// </summary>
        public static string HashPassword(string password, string username)
        {
            var salt      = Encoding.UTF8.GetBytes($"{username.ToLowerInvariant()}:gameos");
            using var kdf = new Rfc2898DeriveBytes(
                password, salt, 100_000, HashAlgorithmName.SHA256);
            return Convert.ToHexString(kdf.GetBytes(32)).ToLowerInvariant();
        }

        // ── GitHub file I/O ───────────────────────────────────────────────────
        /// <summary>
        /// Read and decode a JSON file from the data repository.
        /// Returns (<c>default</c>, <c>null</c>) when the file does not exist (404).
        /// Mirrors <c>githubRead(path)</c> in script.js.
        /// </summary>
        public async Task<(T? Content, string? Sha)> ReadFileAsync<T>(
            string path, CancellationToken ct = default)
        {
            var url  = $"https://api.github.com/repos/{DataRepoOwner}/{DataRepoName}/contents/{path}";
            var resp = await _http.GetAsync(url, ct);

            if (resp.StatusCode == System.Net.HttpStatusCode.NotFound)
                return (default, null);

            if (!resp.IsSuccessStatusCode)
                throw new GameOsException(
                    (int)resp.StatusCode,
                    $"GitHub API error {(int)resp.StatusCode} reading {path}");

            var file = await resp.Content
                .ReadFromJsonAsync<GitHubFileResponse>(cancellationToken: ct)
                ?? throw new GameOsException(500, "Invalid GitHub API response");

            var bytes   = Convert.FromBase64String(file.Content.Replace("\n", ""));
            var json    = Encoding.UTF8.GetString(bytes);
            var content = JsonSerializer.Deserialize<T>(json, _jsonOpts);
            return (content, file.Sha);
        }

        /// <summary>Repo path of a game's aggregated compatibility votes (mirrors <c>_gameCompatPath</c> in script.js).</summary>
        public static string GameCompatPath(string platform, string title)
        {
            string plat = System.Text.RegularExpressions.Regex.Replace(platform ?? "", @"[^A-Za-z0-9._+-]", "_");
            string slug = System.Text.RegularExpressions.Regex.Replace((title ?? "").ToLowerInvariant(), "[^a-z0-9]+", "-").Trim('-');
            if (slug.Length > 100) slug = slug[..100];
            if (slug.Length == 0) slug = "untitled";
            return $"compatibility/{plat}/{slug}.json";
        }

        /// <summary>Community compatibility votes ({ username → green/amber/red }) the website shows; null when none exist.</summary>
        public async Task<Dictionary<string, string>?> GetGameCompatVotesAsync(
            string platform, string title, CancellationToken ct = default)
        {
            var (doc, _) = await ReadFileAsync<JsonElement?>(GameCompatPath(platform, title), ct);
            if (doc is not { ValueKind: JsonValueKind.Object } root ||
                !root.TryGetProperty("votes", out var votes) || votes.ValueKind != JsonValueKind.Object) return null;
            var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var p in votes.EnumerateObject())
                if (p.Value.ValueKind == JsonValueKind.String) map[p.Name] = p.Value.GetString()!;
            return map;
        }

        /// <summary>Community review stats (ratingSum, ratingCount) from stats/popularity.&lt;platform&gt;.json; null when absent.</summary>
        public async Task<(double Sum, int Count)?> GetGameRatingStatAsync(
            string platform, string title, CancellationToken ct = default)
        {
            string plat = System.Text.RegularExpressions.Regex.Replace(platform ?? "", @"[^A-Za-z0-9._+-]", "_");
            var (doc, _) = await ReadFileAsync<JsonElement?>($"stats/popularity.{plat}.json", ct);
            if (doc is not { ValueKind: JsonValueKind.Object } root) return null;
            foreach (var p in root.EnumerateObject())
            {
                if (!string.Equals(p.Name, title, StringComparison.OrdinalIgnoreCase) || p.Value.ValueKind != JsonValueKind.Object) continue;
                double sum = p.Value.TryGetProperty("ratingSum", out var rs) && rs.ValueKind == JsonValueKind.Number ? rs.GetDouble() : 0;
                int cnt = p.Value.TryGetProperty("ratingCount", out var rc) && rc.ValueKind == JsonValueKind.Number ? rc.GetInt32() : 0;
                return (sum, cnt);
            }
            return null;
        }

        /// <summary>Queues a vote for the hourly aggregation workflow (mirrors <c>_recordGameCompat</c> in script.js).</summary>
        public async Task QueueGameCompatVoteAsync(
            string username, string platform, string title, string rating, string? titleId, CancellationToken ct = default)
        {
            string user = username.ToLowerInvariant();
            string agg  = GameCompatPath(platform, title);
            int slash = agg.IndexOf('/', "compatibility/".Length);
            string queuePath = $"compat-queue/{user}/{agg["compatibility/".Length..slash]}__{agg[(slash + 1)..]}";
            var (existing, _) = await ReadFileAsync<JsonElement?>(queuePath, ct);
            if (existing != null) return;
            string? safeId = !string.IsNullOrWhiteSpace(titleId) &&
                System.Text.RegularExpressions.Regex.IsMatch(titleId.Trim(), "^[A-Za-z0-9_-]+$") ? titleId.Trim() : null;
            await WriteFileAsync(queuePath, new Dictionary<string, object?>
            {
                ["username"] = user, ["platform"] = platform, ["title"] = title, ["rating"] = rating,
                ["titleId"] = safeId, ["votedAt"] = DateTime.UtcNow.ToString("o"),
            }, $"Queue compatibility vote: {title} ({platform})", null, ct);
        }

        /// <summary>Queues a Switch title ID seen in an emulator log so it can be added to the games database.</summary>
        public async Task QueueSwitchTitleAsync(string username, string titleId, string title, CancellationToken ct = default)
        {
            if (!System.Text.RegularExpressions.Regex.IsMatch(titleId, "^[0-9A-F]{16}$")) return;
            string path = $"switch-title-queue/{username.ToLowerInvariant()}/{titleId}.json";
            var (existing, _) = await ReadFileAsync<JsonElement?>(path, ct);
            if (existing != null) return;
            await WriteFileAsync(path, new Dictionary<string, object?>
            {
                ["titleId"] = titleId, ["title"] = title, ["queuedAt"] = DateTime.UtcNow.ToString("o"),
            }, $"Queue Switch title: {title} ({titleId})", null, ct);
        }

        /// <summary>Queues de-identified Switch play reports for the automated achievement pipeline.</summary>
        public async Task QueueSwitchLogReportsAsync(
            string username, string titleId, string title, object reports, string hash, CancellationToken ct = default)
        {
            string user = username.ToLowerInvariant();
            if (!System.Text.RegularExpressions.Regex.IsMatch(titleId, "^[A-Za-z0-9]+$")) return;
            await WriteFileAsync($"switch-log-queue/{user}/{titleId}__{hash}.json", new Dictionary<string, object?>
            {
                ["username"] = user, ["titleId"] = titleId, ["title"] = title,
                ["reports"] = reports, ["uploadedAt"] = DateTime.UtcNow.ToString("o"),
            }, $"Queue Switch log data: {title}", null, ct);
        }

        /// <summary>
        /// Create or overwrite a JSON file in the data repository.
        /// Pass <paramref name="sha"/> when overwriting an existing file.
        /// Mirrors <c>githubWrite(path, content, message, sha)</c> in script.js.
        /// </summary>
        public async Task WriteFileAsync(
            string path, object content, string message,
            string? sha = null, CancellationToken ct = default)
        {
            var json   = JsonSerializer.Serialize(content, _jsonOpts);
            var base64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(json));

            var body = new GitHubWriteBody
            {
                Message   = message,
                Content   = base64,
                Sha       = sha,
                Committer = new GitHubCommitter
                {
                    Name  = "Game.OS Bot",
                    Email = "game-os-bot@users.noreply.github.com"
                }
            };

            var url  = $"https://api.github.com/repos/{DataRepoOwner}/{DataRepoName}/contents/{path}";
            var resp = await _http.PutAsJsonAsync(url, body, ct);

            if (!resp.IsSuccessStatusCode)
            {
                var err = await resp.Content.ReadAsStringAsync(ct);
                throw new GameOsException(
                    (int)resp.StatusCode,
                    $"GitHub write error {(int)resp.StatusCode}: {err}");
            }
        }

        // ── Authentication ────────────────────────────────────────────────────
        /// <summary>
        /// Verify username/email and password against the GitHub data repository.
        /// Mirrors <c>verifyAccountGitHub(identifier, password)</c> in script.js.
        /// Returns the <see cref="UserProfile"/> on success, or <c>null</c> on failure.
        /// </summary>
        public async Task<UserProfile?> VerifyLoginAsync(
            string identifier, string password, CancellationToken ct = default)
        {
            string accountKey;
            if (identifier.Contains('@'))
            {
                // Email login: look up username via email index
                var (index, _) = await ReadFileAsync<Dictionary<string, string>>(
                    "accounts/email-index.json", ct);
                if (index == null) return null;
                if (!index.TryGetValue(identifier.ToLowerInvariant(), out accountKey!))
                    return null;
            }
            else
            {
                accountKey = identifier.ToLowerInvariant();
            }

            var (profile, _) = await ReadFileAsync<UserProfile>(
                $"accounts/{accountKey}/profile.json", ct);
            if (profile == null) return null;

            if (!VerifyPassword(password, profile.PasswordHash, profile.Username))
                return null;

            return profile;
        }

        /// <summary>
        /// Verify a password against a stored hash that may be either a bcrypt hash
        /// (produced by the Node.js backend — starts with "$2") or a PBKDF2 hex hash
        /// (produced by the JavaScript frontend in GitHub mode).
        /// Mirrors <c>verifyPassword(password, storedHash, username)</c> in backend/index.js.
        /// </summary>
        private static bool VerifyPassword(string password, string storedHash, string username)
        {
            if (IsBcryptHash(storedHash))
            {
                try { return BCrypt.Net.BCrypt.Verify(password, storedHash); }
                catch { return false; }
            }

            var pbkdf2Hash = HashPassword(password, username);
            return string.Equals(pbkdf2Hash, storedHash, StringComparison.Ordinal);
        }

        /// <summary>Returns true when the stored hash was produced by bcrypt (starts with "$2").</summary>
        private static bool IsBcryptHash(string hash) =>
            !string.IsNullOrEmpty(hash) && hash.StartsWith("$2", StringComparison.Ordinal);

        /// <summary>
        /// Register a new account in the GitHub data repository.
        /// Mirrors <c>createAccountGitHub(username, email, password)</c> in script.js.
        /// Throws <see cref="GameOsException"/> if the username or email is already taken.
        /// </summary>
        public async Task<UserProfile> CreateAccountAsync(
            string username, string email, string password, CancellationToken ct = default)
        {
            var usernameLower = username.ToLowerInvariant();
            var emailLower    = email.ToLowerInvariant();

            // Duplicate username check
            var (existing, _) = await ReadFileAsync<UserProfile>(
                $"accounts/{usernameLower}/profile.json", ct);
            if (existing != null)
                throw new GameOsException(409, "Username already exists.");

            // Duplicate email check
            var (indexContent, indexSha) = await ReadFileAsync<Dictionary<string, string>>(
                "accounts/email-index.json", ct);
            var emailMap = indexContent ?? new Dictionary<string, string>();
            if (emailMap.ContainsKey(emailLower))
                throw new GameOsException(409, "Email already registered.");

            // Create profile
            var profile = new UserProfile
            {
                Username     = username,
                Email        = email,
                PasswordHash = HashPassword(password, username),
                CreatedAt    = DateTimeOffset.UtcNow.ToString("o"),
            };
            await WriteFileAsync(
                $"accounts/{usernameLower}/profile.json",
                profile,
                $"Create account: {username}",
                null, ct);

            // Update email index (up to 3 attempts to handle concurrent write conflicts,
            // matching the retry loop in script.js createAccountGitHub)
            emailMap[emailLower] = usernameLower;
            string? currentIndexSha = indexSha;
            for (int attempt = 0; attempt < 3; attempt++)
            {
                try
                {
                    await WriteFileAsync(
                        "accounts/email-index.json",
                        emailMap,
                        $"Add email index for: {username}",
                        currentIndexSha, ct);
                    break;
                }
                catch (GameOsException ex) when (attempt < 2)
                {
                    // GitHub returns 409 Conflict when the SHA is stale — re-read for
                    // the updated SHA then retry with a brief back-off, mirroring the
                    // retry loop in script.js createAccountGitHub.
                    System.Diagnostics.Debug.WriteLine(
                        $"[GitHubDataService] Email index write conflict (attempt {attempt + 1}): {ex.Message}");
                    var (refreshed, refreshedSha) = await ReadFileAsync<Dictionary<string, string>>(
                        "accounts/email-index.json", ct);
                    emailMap             = refreshed ?? new Dictionary<string, string>();
                    emailMap[emailLower] = usernameLower;
                    currentIndexSha      = refreshedSha;
                    await Task.Delay(200 * (attempt + 1), ct);
                }
            }

            return profile;
        }

        // ── User data reads ───────────────────────────────────────────────────
        public async Task<UserProfile?> GetProfileAsync(
            string username, CancellationToken ct = default)
        {
            var (profile, _) = await ReadFileAsync<UserProfile>(
                $"accounts/{username.ToLowerInvariant()}/profile.json", ct);
            return profile;
        }

        public async Task<List<Game>> GetGamesAsync(
            string username, CancellationToken ct = default)
        {
            var (games, _) = await ReadFileAsync<List<Game>>(
                $"accounts/{username.ToLowerInvariant()}/games.json", ct);
            return games ?? new List<Game>();
        }

        public async Task<List<Game>> GetWishlistAsync(
            string username, CancellationToken ct = default)
        {
            var (games, _) = await ReadFileAsync<List<Game>>(
                $"accounts/{username.ToLowerInvariant()}/wishlist.json", ct);
            return games ?? new List<Game>();
        }

        public async Task<List<Achievement>> GetAchievementsAsync(
            string username, CancellationToken ct = default)
        {
            var (achievements, _) = await ReadFileAsync<List<Achievement>>(
                $"accounts/{username.ToLowerInvariant()}/achievements.json", ct);
            return achievements ?? new List<Achievement>();
        }

        public async Task<List<string>> GetFriendsAsync(
            string username, CancellationToken ct = default)
        {
            var (friends, _) = await ReadFileAsync<List<string>>(
                $"accounts/{username.ToLowerInvariant()}/friends.json", ct);
            return friends ?? new List<string>();
        }

        public async Task<List<FriendRequest>> GetFriendRequestsAsync(
            string username, CancellationToken ct = default)
        {
            var (requests, _) = await ReadFileAsync<List<FriendRequest>>(
                $"accounts/{username.ToLowerInvariant()}/friend_requests.json", ct);
            return requests ?? new List<FriendRequest>();
        }

        public async Task<string?> GetPresenceAsync(
            string username, CancellationToken ct = default)
        {
            try
            {
                var (data, _) = await ReadFileAsync<PresenceData>(
                    $"accounts/{username.ToLowerInvariant()}/presence.json", ct);
                return data?.LastSeen;
            }
            catch (Exception ex)
            {
                System.Diagnostics.Debug.WriteLine(
                    $"[GitHubDataService] GetPresence failed for '{username}': {ex.Message}");
                return null;
            }
        }

        // ── User data writes ──────────────────────────────────────────────────
        /// <summary>
        /// Add a game to the user's library, persisting the full metadata
        /// (cover URL, genre, description, rating, screenshots) so it round-trips
        /// through GitHub exactly the way the website stores game data.
        /// </summary>
        public async Task AddGameAsync(
            string username, Game game,
            CancellationToken ct = default)
        {
            var key = $"accounts/{username.ToLowerInvariant()}/games.json";
            var (games, sha) = await ReadFileAsync<List<Game>>(key, ct);
            var library = games ?? new List<Game>();

            // Don't add duplicates (same title + platform)
            if (library.Any(g =>
                    string.Equals(g.Title,    game.Title,    StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(g.Platform, game.Platform, StringComparison.OrdinalIgnoreCase)))
                return;

            // Stamp AddedAt if the caller left it blank
            if (string.IsNullOrEmpty(game.AddedAt))
                game.AddedAt = DateTimeOffset.UtcNow.ToString("o");

            library.Add(game);
            await WriteFileAsync(key, library, $"Add game '{game.Title}' for {username}", sha, ct);

            // Steam auto-added games feed the shared "New" section of the store.
            if (game.SteamAppId is > 0)
                await RecordNewGameAsync(game, "steam-auto-add", ct);
        }

        public const string NewGamesPath = "store/new-games.json";
        private const int NewGamesMax = 100;

        /// <summary>Reads the shared "New" games feed. Returns an empty list when missing.</summary>
        public async Task<List<NewGameEntry>> GetNewGamesAsync(CancellationToken ct = default)
        {
            try
            {
                var (list, _) = await ReadFileAsync<List<NewGameEntry>>(NewGamesPath, ct);
                return list ?? new List<NewGameEntry>();
            }
            catch { return new List<NewGameEntry>(); }
        }

        /// <summary>Adds/refreshes a game at the top of the "New" feed. Best-effort.</summary>
        public async Task RecordNewGameAsync(Game game, string source, CancellationToken ct = default)
        {
            try
            {
                for (int attempt = 0; attempt < 2; attempt++)
                {
                    var (list, sha) = await ReadFileAsync<List<NewGameEntry>>(NewGamesPath, ct);
                    var feed = list ?? new List<NewGameEntry>();
                    feed.RemoveAll(e =>
                        string.Equals(e.Title,    game.Title,    StringComparison.OrdinalIgnoreCase) &&
                        string.Equals(e.Platform, game.Platform, StringComparison.OrdinalIgnoreCase));
                    feed.Insert(0, new NewGameEntry
                    {
                        Platform   = game.Platform,
                        Title      = game.Title,
                        TitleId    = game.TitleId,
                        CoverUrl   = game.CoverUrl,
                        SteamAppId = game.SteamAppId,
                        Source     = source,
                        AddedAt    = DateTimeOffset.UtcNow.ToString("o"),
                    });
                    if (feed.Count > NewGamesMax) feed.RemoveRange(NewGamesMax, feed.Count - NewGamesMax);
                    try
                    {
                        await WriteFileAsync(NewGamesPath, feed, $"New games feed: {game.Title}", sha, ct);
                        return;
                    }
                    catch when (attempt == 0) { /* SHA conflict — re-read and retry once */ }
                }
            }
            catch { /* best-effort */ }
        }

        public async Task RemoveGameAsync(
            string username, string platform, string title,
            CancellationToken ct = default)
        {
            var key = $"accounts/{username.ToLowerInvariant()}/games.json";
            var (games, sha) = await ReadFileAsync<List<Game>>(key, ct);
            if (games == null) return;

            games.RemoveAll(g =>
                string.Equals(g.Platform, platform, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(g.Title,    title,    StringComparison.OrdinalIgnoreCase));

            await WriteFileAsync(key, games, $"Remove game '{title}' for {username}", sha, ct);
        }

        /// <summary>
        /// Updates a game's accumulated playtime and lastPlayedAt in games.json so other
        /// devices see the new total on their next sync tick.  Retries up to 3 times on
        /// SHA-conflict.  Non-fatal — failures are swallowed.
        /// </summary>
        public async Task UpdateGamePlaytimeAsync(
            string username, string platform, string title,
            int totalMinutes, string lastPlayedAt,
            CancellationToken ct = default)
        {
            var key = $"accounts/{username.ToLowerInvariant()}/games.json";

            for (int attempt = 0; attempt < 3; attempt++)
            {
                try
                {
                    var (games, sha) = await ReadFileAsync<List<Game>>(key, ct);
                    games ??= new List<Game>();

                    var game = games.FirstOrDefault(g =>
                        string.Equals(g.Platform, platform, StringComparison.OrdinalIgnoreCase) &&
                        string.Equals(g.Title,    title,    StringComparison.OrdinalIgnoreCase));

                    if (game == null)
                    {
                        // Played locally but not in the cloud library yet: add it so recently-played
                        // and playtime show up on every other device and the website.
                        game = new Game
                        {
                            Platform = platform, Title = title,
                            AddedAt = DateTimeOffset.UtcNow.ToString("o"),
                        };
                        games.Add(game);
                    }

                    // Only advance playtime forward to avoid stale writes overwriting newer data
                    if (totalMinutes > game.PlaytimeMinutes)
                        game.PlaytimeMinutes = totalMinutes;
                    // Only advance lastPlayedAt forward (ISO 8601 strings sort lexicographically)
                    if (string.IsNullOrEmpty(game.LastPlayedAt)
                        || string.Compare(lastPlayedAt, game.LastPlayedAt, StringComparison.Ordinal) > 0)
                        game.LastPlayedAt = lastPlayedAt;

                    await WriteFileAsync(key, games,
                        $"Playtime: {title} ({platform}) – {game.PlaytimeMinutes}min",
                        sha, ct);
                    return;
                }
                catch (GameOsException ex) when (ex.StatusCode == 409 && attempt < 2)
                {
                    System.Diagnostics.Debug.WriteLine(
                        $"[GitHubDataService] UpdateGamePlaytime SHA conflict (attempt {attempt + 1}): {ex.Message}");
                    await Task.Delay(200 * (attempt + 1), ct);
                }
                catch (Exception ex)
                {
                    System.Diagnostics.Debug.WriteLine(
                        $"[GitHubDataService] UpdateGamePlaytime failed: {ex.Message}");
                    return;
                }
            }
        }

        /// <summary>
        /// Merges newly-unlocked achievements into the user's
        /// <c>accounts/{username}/achievements.json</c> file so they are visible in
        /// the cloud profile and on other devices.
        /// Deduplicates by (Platform, GameTitle, AchievementId) before writing.
        /// Retries up to 3 times on SHA-conflict.  Non-fatal — failures are swallowed.
        /// </summary>
        public async Task SaveAchievementsAsync(
            string username, IReadOnlyList<Achievement> newAchievements,
            CancellationToken ct = default)
        {
            if (newAchievements.Count == 0) return;

            string usernameLower = username.ToLowerInvariant();
            var unlockedAchievements = newAchievements
                .Where(a => !string.IsNullOrEmpty(a.UnlockedAt))
                .ToList();
            if (unlockedAchievements.Count == 0) return;

            var key = $"accounts/{usernameLower}/achievements.json";

            for (int attempt = 0; attempt < 3; attempt++)
            {
                try
                {
                    var (existingAchievements, sha) = await ReadFileAsync<List<Achievement>>(key, ct)
                        .ConfigureAwait(false);
                    var list = existingAchievements ?? new List<Achievement>();

                    bool changed = MergeAchievements(list, unlockedAchievements, matchByGameScope: true);

                    if (changed)
                    {
                        await WriteFileAsync(key, list,
                            $"Sync achievements for {username}",
                            sha, ct).ConfigureAwait(false);
                    }

                    await SyncAchievementMirrorsAsync(usernameLower, unlockedAchievements, ct)
                        .ConfigureAwait(false);
                    return;
                }
                catch (GameOsException ex) when (ex.StatusCode == 409 && attempt < 2)
                {
                    System.Diagnostics.Debug.WriteLine(
                        $"[GitHubDataService] SaveAchievements SHA conflict (attempt {attempt + 1}): {ex.Message}");
                    await Task.Delay(300 * (attempt + 1), ct).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    System.Diagnostics.Debug.WriteLine(
                        $"[GitHubDataService] SaveAchievements failed: {ex.Message}");
                    return;
                }
            }
        }

        /// <summary>
        /// Reads the per-game achievement file from the user's private cloud repo.
        /// Path: <c>accounts/{username}/Achievements/{platform}/{titleKey}/achievements.json</c>
        /// Returns <c>(null, null)</c> when the file does not yet exist.
        /// </summary>
        public async Task<(List<Achievement>? achievements, string? sha)> GetGameAchievementsAsync(
            string username, string platform, string titleKey, CancellationToken ct = default)
        {
            string platformKey = SanitizeAchievementPathSegment(NormalizePlatform(platform), "unknown-platform");
            string titleKeyClean = SanitizeAchievementPathSegment(titleKey, "unknown-title");
            string path = $"accounts/{username.ToLowerInvariant()}/Achievements/{platformKey}/{titleKeyClean}/achievements.json";
            try
            {
                return await ReadFileAsync<List<Achievement>>(path, ct).ConfigureAwait(false);
            }
            catch
            {
                return (null, null);
            }
        }

        /// <summary>
        /// Writes the complete achievement list (locked <b>and</b> unlocked) for a specific
        /// game to the per-game folder in the user's private cloud repo.
        /// Path: <c>accounts/{username}/Achievements/{platform}/{titleKey}/achievements.json</c>
        /// <para>
        /// This differs from <see cref="SaveAchievementsAsync"/> which only writes to the
        /// flat <c>achievements.json</c> and only stores unlocked achievements.  This method
        /// stores <em>all</em> achievements so the cloud profile shows the full list with
        /// locked/unlocked presentation identical to the detail view.
        /// </para>
        /// Retries up to 3 times on SHA-conflict.  Non-fatal — failures are swallowed.
        /// </summary>
        public async Task SaveFullGameAchievementsAsync(
            string username, string platform, string titleKey, string gameTitle,
            IReadOnlyList<Achievement> allAchievements, CancellationToken ct = default)
        {
            if (allAchievements.Count == 0) return;

            string usernameLower = username.ToLowerInvariant();
            string platformKey = SanitizeAchievementPathSegment(NormalizePlatform(platform), "unknown-platform");
            string titleKeyClean = SanitizeAchievementPathSegment(titleKey, "unknown-title");
            string canonicalPath = $"accounts/{usernameLower}/Achievements/{platformKey}/{titleKeyClean}/achievements.json";

            for (int attempt = 0; attempt < 3; attempt++)
            {
                try
                {
                    var (existing, sha) = await ReadFileAsync<List<Achievement>>(canonicalPath, ct)
                        .ConfigureAwait(false);
                    var merged = existing ?? new List<Achievement>();

                    // Merge ALL achievements (locked + unlocked).
                    // Locked achievements have an empty UnlockedAt — that is intentional.
                    bool changed = MergeAchievements(merged, allAchievements, matchByGameScope: false);

                    if (changed || sha == null)
                    {
                        await WriteFileAsync(canonicalPath, merged,
                            $"Sync achievements: {gameTitle} ({platform})", sha, ct)
                            .ConfigureAwait(false);
                    }
                    return;
                }
                catch (GameOsException ex) when (ex.StatusCode == 409 && attempt < 2)
                {
                    System.Diagnostics.Debug.WriteLine(
                        $"[GitHubDataService] SaveFullGameAchievements SHA conflict (attempt {attempt + 1}): {ex.Message}");
                    await Task.Delay(300 * (attempt + 1), ct).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    System.Diagnostics.Debug.WriteLine(
                        $"[GitHubDataService] SaveFullGameAchievements failed for {canonicalPath}: {ex.Message}");
                    return;
                }
            }
        }

        private async Task SyncAchievementMirrorsAsync(
            string usernameLower,
            IReadOnlyList<Achievement> achievements,
            CancellationToken ct)
        {
            List<Game>? games = null;
            try
            {
                (games, _) = await ReadFileAsync<List<Game>>(
                    $"accounts/{usernameLower}/games.json", ct).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                System.Diagnostics.Debug.WriteLine(
                    $"[GitHubDataService] Achievement mirror games lookup failed: {ex.Message}");
            }

            var targets = BuildAchievementMirrorTargets(usernameLower, achievements, games);

            foreach (var target in targets)
            {
                try
                {
                    for (int attempt = 0; attempt < 3; attempt++)
                    {
                        try
                        {
                            var (canonicalAchievements, canonicalSha) =
                                await ReadFileAsync<List<Achievement>>(target.CanonicalPath, ct).ConfigureAwait(false);

                            // Fall back to legacy path only when canonical has no data yet (one-way migration).
                            List<Achievement>? seed = canonicalAchievements;
                            if (seed == null)
                            {
                                var (legacyAchievements, _) =
                                    await ReadFileAsync<List<Achievement>>(target.LegacyPath, ct).ConfigureAwait(false);
                                seed = legacyAchievements;
                            }

                            var merged = seed != null ? new List<Achievement>(seed) : new List<Achievement>();

                            bool changed = MergeAchievements(merged, target.Achievements, matchByGameScope: false);

                            if (changed || canonicalSha == null)
                            {
                                await WriteFileAsync(
                                    target.CanonicalPath,
                                    merged,
                                    $"Achievement mirror: {target.GameTitle} ({target.Platform})",
                                    canonicalSha,
                                    ct).ConfigureAwait(false);
                            }

                            break;
                        }
                        catch (GameOsException ex) when (ex.StatusCode == 409 && attempt < 2)
                        {
                            await Task.Delay(200 * (attempt + 1), ct).ConfigureAwait(false);
                        }
                    }
                }
                catch (Exception ex)
                {
                    System.Diagnostics.Debug.WriteLine(
                        $"[GitHubDataService] Achievement mirror write failed for {target.CanonicalPath}: {ex.Message}");
                }
            }
        }

        private static List<AchievementMirrorTarget> BuildAchievementMirrorTargets(
            string usernameLower,
            IReadOnlyList<Achievement> achievements,
            List<Game>? games)
        {
            var targets = new Dictionary<string, AchievementMirrorTarget>(StringComparer.OrdinalIgnoreCase);

            foreach (var achievement in achievements)
            {
                string platform = NormalizePlatform(achievement.Platform ?? string.Empty);
                string platformKey = SanitizeAchievementPathSegment(platform, "unknown-platform");
                string titleKey = ResolveAchievementTitleKey(games, platform, achievement.GameTitle);
                string canonicalPath =
                    $"accounts/{usernameLower}/Achievements/{platformKey}/{titleKey}/achievements.json";
                // The legacy misspelled path is tracked only as a migration read source.
                string legacyPath =
                    $"accounts/{usernameLower}/Achivements/{platformKey}/{titleKey}/achievements.json";

                if (!targets.TryGetValue(canonicalPath, out var target))
                {
                    target = new AchievementMirrorTarget(
                        canonicalPath,
                        legacyPath,
                        achievement.GameTitle,
                        platform);
                    targets[canonicalPath] = target;
                }

                target.Achievements.Add(achievement);
            }

            return targets.Values.ToList();
        }

        private static bool MergeAchievements(
            List<Achievement> destination,
            IReadOnlyList<Achievement> incoming,
            bool matchByGameScope)
        {
            bool changed = false;

            foreach (var achievement in incoming)
            {
                int existingIndex = destination.FindIndex(existing =>
                    AchievementsMatch(existing, achievement) &&
                    (!matchByGameScope ||
                     (string.Equals(existing.Platform, achievement.Platform, StringComparison.OrdinalIgnoreCase) &&
                       string.Equals(existing.GameTitle, achievement.GameTitle, StringComparison.OrdinalIgnoreCase))));

                if (existingIndex == -1)
                {
                    destination.Add(achievement);
                    changed = true;
                    continue;
                }

                var existingAchievement = destination[existingIndex];
                if (AchievementEquals(existingAchievement, achievement))
                    continue;

                destination[existingIndex] = new Achievement
                {
                    Platform = string.IsNullOrEmpty(achievement.Platform) ? existingAchievement.Platform : achievement.Platform,
                    GameTitle = string.IsNullOrEmpty(achievement.GameTitle) ? existingAchievement.GameTitle : achievement.GameTitle,
                    AchievementId = string.IsNullOrEmpty(achievement.AchievementId) ? existingAchievement.AchievementId : achievement.AchievementId,
                    Name = string.IsNullOrEmpty(achievement.Name) ? existingAchievement.Name : achievement.Name,
                    Description = string.IsNullOrEmpty(achievement.Description) ? existingAchievement.Description : achievement.Description,
                    UnlockedAt = string.IsNullOrEmpty(achievement.UnlockedAt) ? existingAchievement.UnlockedAt : achievement.UnlockedAt,
                    IconUrl = string.IsNullOrEmpty(achievement.IconUrl) ? existingAchievement.IconUrl : achievement.IconUrl,
                };
                changed = true;
            }

            return changed;
        }

        private static bool AchievementsMatch(Achievement existing, Achievement incoming)
        {
            if (!string.IsNullOrWhiteSpace(existing.AchievementId) &&
                !string.IsNullOrWhiteSpace(incoming.AchievementId))
            {
                return string.Equals(
                    existing.AchievementId,
                    incoming.AchievementId,
                    StringComparison.OrdinalIgnoreCase);
            }

            return !string.IsNullOrWhiteSpace(existing.Name) &&
                   !string.IsNullOrWhiteSpace(incoming.Name) &&
                   string.Equals(existing.Name, incoming.Name, StringComparison.OrdinalIgnoreCase);
        }

        private static bool AchievementEquals(Achievement left, Achievement right)
            => string.Equals(left.Platform, right.Platform, StringComparison.OrdinalIgnoreCase) &&
               string.Equals(left.GameTitle, right.GameTitle, StringComparison.OrdinalIgnoreCase) &&
               string.Equals(left.AchievementId, right.AchievementId, StringComparison.OrdinalIgnoreCase) &&
               string.Equals(left.Name, right.Name, StringComparison.Ordinal) &&
               string.Equals(left.Description, right.Description, StringComparison.Ordinal) &&
               string.Equals(left.UnlockedAt, right.UnlockedAt, StringComparison.Ordinal) &&
               string.Equals(left.IconUrl, right.IconUrl, StringComparison.Ordinal);

        private static string ResolveAchievementTitleKey(
            List<Game>? games,
            string platform,
            string gameTitle)
        {
            string normalizedPlatform = NormalizePlatform(platform);
            var match = games?.FirstOrDefault(g =>
                string.Equals(NormalizePlatform(g.Platform ?? string.Empty), normalizedPlatform, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(g.Title, gameTitle, StringComparison.OrdinalIgnoreCase) &&
                IsSafeAchievementPathSegment(g.TitleId));

            if (match?.TitleId != null)
                return match.TitleId.Trim();

            return SanitizeAchievementPathSegment(gameTitle, "unknown-title");
        }

        private static bool IsSafeAchievementPathSegment(string? value)
        {
            if (string.IsNullOrWhiteSpace(value)) return false;
            return value.Trim().All(c => char.IsLetterOrDigit(c) || c == '_' || c == '-');
        }

        private static string SanitizeAchievementPathSegment(string? value, string fallback)
        {
            var trimmed = (value ?? string.Empty).Trim();
            var cleaned = new string(trimmed
                .Select(c => char.IsLetterOrDigit(c) || c == '.' || c == '_' || c == '-' ? c : '_')
                .ToArray());

            if (cleaned.Length > 80)
                cleaned = cleaned.Substring(0, 80);

            return string.IsNullOrWhiteSpace(cleaned) ? fallback : cleaned;
        }

        private sealed class AchievementMirrorTarget
        {
            public AchievementMirrorTarget(string canonicalPath, string legacyPath, string gameTitle, string platform)
            {
                CanonicalPath = canonicalPath;
                LegacyPath = legacyPath;
                GameTitle = gameTitle;
                Platform = platform;
            }

            public string CanonicalPath { get; }
            /// <summary>Read-only migration source. Never written; used only when canonical path has no data yet.</summary>
            public string LegacyPath { get; }
            public string GameTitle { get; }
            public string Platform { get; }
            public List<Achievement> Achievements { get; } = new();
        }

        // ── Activity / Playtime ───────────────────────────────────────────────
        /// <summary>
        /// Appends a completed play session to the user's cloud activity log
        /// at <c>accounts/{username}/activity.json</c>.  Trims the log to the
        /// last 500 entries (same cap as the Node.js backend).
        /// Retries up to 3 times on a GitHub SHA-conflict (409) to handle
        /// concurrent writes from multiple devices.
        /// Non-fatal — failures are swallowed.
        /// </summary>
        public async Task LogActivityAsync(
            string username, string platform, string gameTitle, string? titleId,
            DateTime startedAt, DateTime endedAt, int minutesPlayed,
            CancellationToken ct = default)
        {
            const int maxEntries = 500;
            var key = $"accounts/{username.ToLowerInvariant()}/activity.json";

            var entry = new Models.ActivityEntry
            {
                Platform      = platform,
                GameTitle     = gameTitle,
                TitleId       = titleId,
                SessionStart  = startedAt.ToString("o"),
                SessionEnd    = endedAt.ToString("o"),
                MinutesPlayed = minutesPlayed,
                LoggedAt      = DateTimeOffset.UtcNow.ToString("o"),
            };

            for (int attempt = 0; attempt < 3; attempt++)
            {
                try
                {
                    var (existing, sha) = await ReadFileAsync<List<Models.ActivityEntry>>(key, ct);
                    var log = existing ?? new List<Models.ActivityEntry>();
                    log.Add(entry);
                    if (log.Count > maxEntries)
                        log.RemoveRange(0, log.Count - maxEntries);

                    await WriteFileAsync(key, log,
                        $"Activity: {gameTitle} ({platform}) – {minutesPlayed}min",
                        sha, ct);
                    return;
                }
                catch (GameOsException ex) when (ex.StatusCode == 409 && attempt < 2)
                {
                    System.Diagnostics.Debug.WriteLine(
                        $"[GitHubDataService] LogActivity SHA conflict (attempt {attempt + 1}): {ex.Message}");
                    await Task.Delay(200 * (attempt + 1), ct);
                }
                catch (Exception ex)
                {
                    System.Diagnostics.Debug.WriteLine(
                        $"[GitHubDataService] LogActivity failed: {ex.Message}");
                    return;
                }
            }
        }

        /// <summary>
        /// Reads the user's full cloud activity log from
        /// <c>accounts/{username}/activity.json</c>.
        /// Returns an empty list when the file does not exist or on error.
        /// </summary>
        public async Task<List<Models.ActivityEntry>> GetActivityAsync(
            string username, CancellationToken ct = default)
        {
            try
            {
                var (entries, _) = await ReadFileAsync<List<Models.ActivityEntry>>(
                    $"accounts/{username.ToLowerInvariant()}/activity.json", ct);
                return entries ?? new List<Models.ActivityEntry>();
            }
            catch { return new List<Models.ActivityEntry>(); }
        }

        /// <summary>Publishes (or clears, when <paramref name="info"/> is null) the account's live broadcast marker.</summary>
        public async Task SetBroadcastAsync(string username, Models.BroadcastInfo? info, CancellationToken ct = default)
        {
            try
            {
                var key = $"accounts/{username.ToLowerInvariant()}/broadcast.json";
                var (_, sha) = await ReadFileAsync<Models.BroadcastInfo>(key, ct);
                var data = info ?? new Models.BroadcastInfo { Live = false };
                await WriteFileAsync(key, data, $"Broadcast {(data.Live ? "start" : "stop")}: {username}", sha, ct);
            }
            catch (Exception ex)
            {
                System.Diagnostics.Debug.WriteLine($"[GitHubDataService] SetBroadcast failed: {ex.Message}");
            }
        }

        public async Task UpdatePresenceAsync(
            string username, CancellationToken ct = default)
        {
            try
            {
                var key = $"accounts/{username.ToLowerInvariant()}/presence.json";
                var (_, sha) = await ReadFileAsync<PresenceData>(key, ct);
                var data = new PresenceData
                {
                    Username = username,
                    LastSeen = DateTimeOffset.UtcNow.ToString("o"),
                };
                await WriteFileAsync(key, data, $"Update presence: {username}", sha, ct);
            }
            catch (Exception ex)
            {
                System.Diagnostics.Debug.WriteLine(
                    $"[GitHubDataService] UpdatePresence failed: {ex.Message}");
            }
        }

        /// <summary>
        /// Writes a sync signal to <c>accounts/{username}/sync-signal.json</c> so other
        /// open instances detect the change within their 30-second heartbeat poll.
        /// Non-fatal — failures are swallowed.
        /// </summary>
        public async Task WriteSyncSignalAsync(string username, CancellationToken ct = default)
        {
            try
            {
                var key = $"accounts/{username.ToLowerInvariant()}/sync-signal.json";
                var (_, sha) = await ReadFileAsync<Models.SyncSignal>(key, ct);
                var signal = new Models.SyncSignal
                {
                    LastActivityAt = DateTimeOffset.UtcNow.ToString("o"),
                };
                await WriteFileAsync(key, signal, $"Sync signal: {username}", sha, ct);
            }
            catch (Exception ex)
            {
                System.Diagnostics.Debug.WriteLine(
                    $"[GitHubDataService] WriteSyncSignal failed: {ex.Message}");
            }
        }

        /// <summary>
        /// Reads the sync signal from <c>accounts/{username}/sync-signal.json</c>.
        /// Returns the <c>lastActivityAt</c> ISO timestamp, or <c>null</c> when not set or on error.
        /// </summary>
        public async Task<string?> ReadSyncSignalAsync(string username, CancellationToken ct = default)
        {
            try
            {
                var (signal, _) = await ReadFileAsync<Models.SyncSignal>(
                    $"accounts/{username.ToLowerInvariant()}/sync-signal.json", ct);
                return signal?.LastActivityAt;
            }
            catch { return null; }
        }

        public async Task SendMessageAsync(
            string from, string to, string text, CancellationToken ct = default)
        {
            // Thread file key is always <lower_alphabetical_first>_<lower_alphabetical_second>
            var (a, b) = BuildThreadKey(from, to);
            var key = $"accounts/messages/{a}_{b}.json";

            var (existing, sha) = await ReadFileAsync<List<Message>>(key, ct);
            var thread = existing ?? new List<Message>();
            thread.Add(new Message
            {
                From   = from,
                Text   = text,
                SentAt = DateTimeOffset.UtcNow.ToString("o"),
            });
            await WriteFileAsync(key, thread, $"Message from {from} to {to}", sha, ct);
        }

        public async Task<List<Message>> GetMessagesAsync(
            string username, string withUsername, CancellationToken ct = default)
        {
            var (a, b) = BuildThreadKey(username, withUsername);
            var (messages, _) = await ReadFileAsync<List<Message>>(
                $"accounts/messages/{a}_{b}.json", ct);
            return messages ?? new List<Message>();
        }

        // ── Invites (GitHub-direct mode) ──────────────────────────────────────

        /// <summary>
        /// Sends a game invite to <paramref name="toUsername"/> by appending an entry to
        /// their <c>accounts/{user}/invites.json</c> file.  The invite is also delivered
        /// as a message in the shared conversation file so it appears in the messages inbox.
        /// </summary>
        public async Task<string> SendInviteAsync(
            string fromUsername,
            string toUsername,
            string gameName,
            string platform,
            string connectionType,
            CancellationToken ct = default,
            GameInvite? watch = null)
        {
            string toLower   = toUsername.ToLowerInvariant();
            string fromLower = fromUsername.ToLowerInvariant();
            string inviteId  = Guid.NewGuid().ToString("N")[..16];

            // Write invite entry to recipient's invites.json
            var invitesKey = $"accounts/{toLower}/invites.json";
            var (invites, invitesSha) = await ReadFileAsync<List<GameInvite>>(invitesKey, ct);
            var inviteList = invites ?? new List<GameInvite>();
            inviteList.Add(new GameInvite
            {
                InviteId       = inviteId,
                From           = fromUsername,
                GameName       = gameName.Trim(),
                Platform       = platform.Trim(),
                ConnectionType = connectionType.Trim(),
                SentAt         = DateTimeOffset.UtcNow.ToString("o"),
                Status         = "pending",
                Kind           = watch?.Kind,
                RoomId         = watch?.RoomId,
                RelayUrl       = watch?.RelayUrl,
                MediaType      = watch?.MediaType,
                Season         = watch?.Season,
                Episode        = watch?.Episode,
            });
            await WriteFileAsync(invitesKey, inviteList,
                $"Invite from {fromUsername} to {toUsername} for {gameName}", invitesSha, ct);

            // Also deliver the invite as a message so it surfaces in the inbox conversation.
            string platformStr = string.IsNullOrWhiteSpace(platform) ? "" : $" ({platform.Trim()})";
            string connStr     = string.IsNullOrWhiteSpace(connectionType) ? "" : $" via {connectionType.Trim()}";
            string notifyText  = watch != null
                ? $"[Watch Party] Join me watching {gameName.Trim()}"
                : $"[Game Invite] Join me in {gameName.Trim()}{platformStr}{connStr}";
            var (a, b) = BuildThreadKey(fromLower, toLower);
            var convKey = $"accounts/messages/{a}_{b}.json";
            var (msgs, msgSha) = await ReadFileAsync<List<Message>>(convKey, ct);
            var msgList = msgs ?? new List<Message>();
            msgList.Add(new Message
            {
                From   = fromUsername,
                Text   = notifyText,
                SentAt = DateTimeOffset.UtcNow.ToString("o"),
            });
            await WriteFileAsync(convKey, msgList,
                $"Invite message from {fromUsername} to {toUsername}", msgSha, ct);
            return inviteId;
        }

        /// <summary>Current status ("pending" / "accepted" / "declined") of an invite sent to <paramref name="toUsername"/>, or null if missing.</summary>
        public async Task<string?> GetInviteStatusAsync(string toUsername, string inviteId, CancellationToken ct = default)
        {
            var (invites, _) = await ReadFileAsync<List<GameInvite>>($"accounts/{toUsername.ToLowerInvariant()}/invites.json", ct);
            return invites?.FirstOrDefault(i => i.InviteId == inviteId)?.Status;
        }

        /// <summary>Marks one of <paramref name="username"/>'s own invites accepted / declined (GitHub data mode).</summary>
        public async Task RespondInviteAsync(string username, string inviteId, string response, CancellationToken ct = default)
        {
            var key = $"accounts/{username.ToLowerInvariant()}/invites.json";
            var (invites, sha) = await ReadFileAsync<List<GameInvite>>(key, ct);
            var invite = invites?.FirstOrDefault(i => i.InviteId == inviteId);
            if (invites == null || invite == null) return;
            invite.Status = response;
            invite.RespondedAt = DateTimeOffset.UtcNow.ToString("o");
            await WriteFileAsync(key, invites, $"Invite {response}: {inviteId}", sha, ct);
        }

        /// <summary>
        /// Returns all pending game invites for <paramref name="username"/>.
        /// </summary>
        public async Task<List<GameInvite>> GetInvitesAsync(
            string username, CancellationToken ct = default)
        {
            var (invites, _) = await ReadFileAsync<List<GameInvite>>(
                $"accounts/{username.ToLowerInvariant()}/invites.json", ct);
            return invites ?? new List<GameInvite>();
        }

        // ── LFG / group rooms (GitHub-direct mode) ────────────────────────────

        private const string LfgRoomsKey = "lfg/rooms.json";
        private static readonly TimeSpan LfgRoomTtl = TimeSpan.FromMinutes(3);

        public sealed class LfgRoomRecord
        {
            public string RoomId { get; set; } = "";
            public string Host { get; set; } = "";
            public string Game { get; set; } = "";
            public string Platform { get; set; } = "";
            public string Kind { get; set; } = "lfg";
            public string Endpoint { get; set; } = "";
            public int MaxPlayers { get; set; } = 4;
            public List<string> Members { get; set; } = new();
            public string LastSeen { get; set; } = "";
        }

        private static bool LfgAlive(LfgRoomRecord r) =>
            DateTimeOffset.TryParse(r.LastSeen, out var t) && DateTimeOffset.UtcNow - t < LfgRoomTtl;

        private async Task<(List<LfgRoomRecord> Rooms, string? Sha)> ReadLfgRoomsAsync(CancellationToken ct)
        {
            var (rooms, sha) = await ReadFileAsync<List<LfgRoomRecord>>(LfgRoomsKey, ct);
            return ((rooms ?? new()).Where(LfgAlive).ToList(), sha);
        }

        public async Task<string> CreateLfgRoomAsync(string host, string game, string platform, string kind,
            string endpoint, int maxPlayers, CancellationToken ct = default)
        {
            var (rooms, sha) = await ReadLfgRoomsAsync(ct);
            rooms.RemoveAll(r => string.Equals(r.Host, host, StringComparison.OrdinalIgnoreCase));
            var id = Guid.NewGuid().ToString("N")[..12];
            rooms.Add(new LfgRoomRecord
            {
                RoomId = id, Host = host, Game = game, Platform = platform,
                Kind = kind == "group" ? "group" : "lfg", Endpoint = endpoint,
                MaxPlayers = Math.Clamp(maxPlayers, 2, 64), Members = new() { host },
                LastSeen = DateTimeOffset.UtcNow.ToString("o"),
            });
            await WriteFileAsync(LfgRoomsKey, rooms, $"LFG room by {host}", sha, ct);
            return id;
        }

        public async Task<List<LfgRoom>> ListLfgRoomsAsync(string game, string platform, CancellationToken ct = default)
        {
            var (rooms, _) = await ReadLfgRoomsAsync(ct);
            return rooms
                .Where(r => string.Equals(r.Game, game, StringComparison.OrdinalIgnoreCase)
                         && string.Equals(r.Platform, platform, StringComparison.OrdinalIgnoreCase))
                .Select(r => new LfgRoom
                {
                    RoomId = r.RoomId, Host = r.Host, Game = r.Game, Platform = r.Platform,
                    Kind = r.Kind, MaxPlayers = r.MaxPlayers, Members = r.Members,
                }).ToList();
        }

        public async Task<(string Endpoint, string Host, string Game, string Platform)> JoinLfgRoomAsync(
            string user, string roomId, CancellationToken ct = default)
        {
            var (rooms, sha) = await ReadLfgRoomsAsync(ct);
            var room = rooms.FirstOrDefault(r => r.RoomId == roomId)
                ?? throw new GameOsException(404, "Room is no longer available.");
            if (!room.Members.Contains(user, StringComparer.OrdinalIgnoreCase))
            {
                if (room.Members.Count >= room.MaxPlayers) throw new GameOsException(409, "Room is full.");
                room.Members.Add(user);
                await WriteFileAsync(LfgRoomsKey, rooms, $"{user} joined LFG room", sha, ct);
            }
            return (room.Endpoint, room.Host, room.Game, room.Platform);
        }

        public async Task LfgRoomHeartbeatAsync(string roomId, CancellationToken ct = default)
        {
            var (rooms, sha) = await ReadLfgRoomsAsync(ct);
            var room = rooms.FirstOrDefault(r => r.RoomId == roomId);
            if (room == null) return;
            room.LastSeen = DateTimeOffset.UtcNow.ToString("o");
            await WriteFileAsync(LfgRoomsKey, rooms, "LFG heartbeat", sha, ct);
        }

        public async Task CloseLfgRoomAsync(string roomId, CancellationToken ct = default)
        {
            var (rooms, sha) = await ReadLfgRoomsAsync(ct);
            if (rooms.RemoveAll(r => r.RoomId == roomId) > 0)
                await WriteFileAsync(LfgRoomsKey, rooms, "Close LFG room", sha, ct);
        }

        public async Task SendFriendRequestAsync(
            string from, string to, CancellationToken ct = default)
        {
            var fromLower = from.ToLowerInvariant();
            var toLower   = to.ToLowerInvariant();

            // Add to recipient's incoming requests
            var reqKey = $"accounts/{toLower}/friend_requests.json";
            var (requests, reqSha) = await ReadFileAsync<List<FriendRequest>>(reqKey, ct);
            var reqList = requests ?? new List<FriendRequest>();
            reqList.Add(new FriendRequest { From = from, SentAt = DateTimeOffset.UtcNow.ToString("o") });
            await WriteFileAsync(reqKey, reqList, $"Friend request from {from} to {to}", reqSha, ct);

            // Add to sender's sent requests.
            // In sent_requests.json the FriendRequest.From field holds the RECIPIENT
            // (the person the request was sent to), so that AcceptFriendRequestAsync
            // can locate and remove this entry by matching on the accepter's username.
            var sentKey = $"accounts/{fromLower}/sent_requests.json";
            var (sent, sentSha) = await ReadFileAsync<List<FriendRequest>>(sentKey, ct);
            var sentList = sent ?? new List<FriendRequest>();
            sentList.Add(new FriendRequest { From = to, SentAt = DateTimeOffset.UtcNow.ToString("o") });
            await WriteFileAsync(sentKey, sentList, $"Sent friend request from {from} to {to}", sentSha, ct);
        }

        public async Task AcceptFriendRequestAsync(
            string username, string fromUsername, CancellationToken ct = default)
        {
            var userLower = username.ToLowerInvariant();
            var fromLower = fromUsername.ToLowerInvariant();

            // Remove from incoming requests
            var reqKey = $"accounts/{userLower}/friend_requests.json";
            var (requests, reqSha) = await ReadFileAsync<List<FriendRequest>>(reqKey, ct);
            if (requests != null)
            {
                requests.RemoveAll(r =>
                    string.Equals(r.From, fromUsername, StringComparison.OrdinalIgnoreCase));
                await WriteFileAsync(reqKey, requests,
                    $"Accept friend request from {fromUsername}", reqSha, ct);
            }

            // Remove from sender's sent requests
            var sentKey = $"accounts/{fromLower}/sent_requests.json";
            var (sent, sentSha) = await ReadFileAsync<List<FriendRequest>>(sentKey, ct);
            if (sent != null)
            {
                sent.RemoveAll(r =>
                    string.Equals(r.From, username, StringComparison.OrdinalIgnoreCase));
                await WriteFileAsync(sentKey, sent,
                    $"Friend request accepted by {username}", sentSha, ct);
            }

            // Add to both users' friends lists
            await AddFriendAsync(userLower, fromUsername, ct);
            await AddFriendAsync(fromLower, username, ct);
        }

        public async Task DeclineFriendRequestAsync(
            string username, string fromUsername, CancellationToken ct = default)
        {
            var userLower = username.ToLowerInvariant();
            var fromLower = fromUsername.ToLowerInvariant();

            var reqKey = $"accounts/{userLower}/friend_requests.json";
            var (requests, reqSha) = await ReadFileAsync<List<FriendRequest>>(reqKey, ct);
            if (requests != null)
            {
                requests.RemoveAll(r =>
                    string.Equals(r.From, fromUsername, StringComparison.OrdinalIgnoreCase));
                await WriteFileAsync(reqKey, requests,
                    $"Decline friend request from {fromUsername}", reqSha, ct);
            }

            var sentKey = $"accounts/{fromLower}/sent_requests.json";
            var (sent, sentSha) = await ReadFileAsync<List<FriendRequest>>(sentKey, ct);
            if (sent != null)
            {
                sent.RemoveAll(r =>
                    string.Equals(r.From, username, StringComparison.OrdinalIgnoreCase));
                await WriteFileAsync(sentKey, sent,
                    $"Friend request declined by {username}", sentSha, ct);
            }
        }

        // ── Helpers ───────────────────────────────────────────────────────────
        private async Task AddFriendAsync(
            string userLower, string friendUsername, CancellationToken ct)
        {
            var key = $"accounts/{userLower}/friends.json";
            var (friends, sha) = await ReadFileAsync<List<string>>(key, ct);
            var list = friends ?? new List<string>();
            if (!list.Exists(f => string.Equals(f, friendUsername,
                                                 StringComparison.OrdinalIgnoreCase)))
                list.Add(friendUsername);
            await WriteFileAsync(key, list, $"Add friend {friendUsername} for {userLower}", sha, ct);
        }

        private static (string a, string b) BuildThreadKey(string user1, string user2)
        {
            var lo1 = user1.ToLowerInvariant();
            var lo2 = user2.ToLowerInvariant();
            return string.Compare(lo1, lo2, StringComparison.Ordinal) <= 0
                ? (lo1, lo2)
                : (lo2, lo1);
        }

        public void Dispose() => _http.Dispose();

        // ── Public App Store (no auth required) ──────────────────────────────

        /// <summary>
        /// Raw URL for the App Store data file in the public Koriebonx98/AppStore- repository.
        /// </summary>
        private static readonly string AppStoreDataUrl =
            "https://raw.githubusercontent.com/Koriebonx98/AppStore-/main/data.json";

        /// <summary>Cached in-memory copy of the App Store entry list.</summary>
        private static List<AppStoreEntry>? _appStoreCache;

        /// <summary>
        /// Fetches all app entries from the public Koriebonx98/AppStore- repository.
        /// Results are cached in memory for the session lifetime.
        /// </summary>
        public static async Task<List<AppStoreEntry>> FetchAppStoreAsync(
            CancellationToken ct = default)
        {
            if (_appStoreCache != null)
                return _appStoreCache;

            try
            {
                var resp = await _rawHttp.GetAsync(AppStoreDataUrl, ct);
                if (!resp.IsSuccessStatusCode)
                    return new List<AppStoreEntry>();

                var json = await resp.Content.ReadAsStringAsync(ct);
                var opts = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };
                var entries = JsonSerializer.Deserialize<List<AppStoreEntry>>(json, opts)
                              ?? new List<AppStoreEntry>();

                _appStoreCache = entries;
                return entries;
            }
            catch
            {
                return new List<AppStoreEntry>();
            }
        }

        // ── Public Games Database (no auth required) ──────────────────────────

        /// <summary>
        /// Base URL for raw content in the public Koriebonx98/Games.Database repository.
        /// Mirrors <c>GAMES_DB_RAW_BASE</c> in script.js.
        /// </summary>
        public static readonly string GamesDbRawBase =
            "https://raw.githubusercontent.com/Koriebonx98/Games.Database/main";

        /// <summary>
        /// The built-in fallback platforms for the Games.Database repository.
        /// Used when the dynamic discovery call (<see cref="FetchAvailablePlatformsAsync"/>)
        /// is not yet complete or fails.
        /// </summary>
        public static readonly string[] GamesDbPlatforms =
            { "PC", "PS3", "PS4", "Switch", "Xbox 360" };

        // In-memory cache of dynamically discovered platforms.
        // Null = not yet fetched; populated by FetchAvailablePlatformsAsync.
        private static string[]? _discoveredPlatforms;
        private static readonly SemaphoreSlim _platformDiscoverySem = new(1, 1);

        /// <summary>
        /// Returns the current list of known platforms: the dynamically-discovered list if
        /// available, otherwise the built-in <see cref="GamesDbPlatforms"/> fallback.
        /// </summary>
        public static string[] KnownPlatforms =>
            _discoveredPlatforms ?? GamesDbPlatforms;

        /// <summary>
        /// Queries the GitHub Contents API to discover all <c>{Platform}.Games.json</c>
        /// files in the public Games.Database repository, and caches the result.
        /// Falls back silently to <see cref="GamesDbPlatforms"/> on any error.
        /// </summary>
        public static async Task<string[]> FetchAvailablePlatformsAsync(
            CancellationToken ct = default)
        {
            // Return cached result immediately to avoid redundant API calls.
            if (_discoveredPlatforms != null)
                return _discoveredPlatforms;

            if (!await _platformDiscoverySem.WaitAsync(0, ct).ConfigureAwait(false))
            {
                // Another caller is already fetching — return fallback and let them cache.
                return GamesDbPlatforms;
            }

            try
            {
                // GitHub Contents API: list files at the root of the repository.
                var url = "https://api.github.com/repos/Koriebonx98/Games.Database/contents/";
                using var req = new System.Net.Http.HttpRequestMessage(
                    System.Net.Http.HttpMethod.Get, url);
                req.Headers.UserAgent.ParseAdd("GameOS-Launcher/2.0");
                req.Headers.Accept.ParseAdd("application/vnd.github.v3+json");

                using var resp = await _rawHttp.SendAsync(req, ct).ConfigureAwait(false);
                if (!resp.IsSuccessStatusCode)
                    return _discoveredPlatforms ?? GamesDbPlatforms;

                var json   = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                var opts   = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };
                using var doc = JsonDocument.Parse(json);

                var platforms = new List<string>();
                foreach (var entry in doc.RootElement.EnumerateArray())
                {
                    if (!entry.TryGetProperty("name", out var nameProp)) continue;
                    string name = nameProp.GetString() ?? "";

                    // Match files named "{Platform}.Games.json"
                    if (!name.EndsWith(".Games.json", StringComparison.OrdinalIgnoreCase)) continue;

                    string platformName = name[..^".Games.json".Length];
                    if (!string.IsNullOrWhiteSpace(platformName))
                        platforms.Add(platformName);
                }

                if (platforms.Count > 0)
                {
                    // Sort: keep PC first (largest database), then alphabetically.
                    platforms.Sort((a, b) =>
                        a == "PC" ? -1 : b == "PC" ? 1 : string.Compare(a, b, StringComparison.OrdinalIgnoreCase));
                    _discoveredPlatforms = platforms.ToArray();
                    return _discoveredPlatforms;
                }
            }
            catch { /* best-effort — fall through to built-in list */ }
            finally
            {
                _platformDiscoverySem.Release();
            }

            return GamesDbPlatforms;
        }

        // Shared HttpClient for public raw.githubusercontent.com fetches (no auth needed).
        // Static lifetime matches the application: a static HttpClient is intentionally not
        // disposed — it is safe to share for the process lifetime and disposing would cause
        // ObjectDisposedException on subsequent requests.
        private static readonly HttpClient _rawHttp = CreateRawHttpClient();

        private static HttpClient CreateRawHttpClient()
        {
            var c = new HttpClient();
            c.DefaultRequestHeaders.UserAgent.ParseAdd("GameOS-Launcher/2.0");
            return c;
        }

        // ── Games Database cache ──────────────────────────────────────────────

        /// <summary>
        /// Maps verbose RetroArch/Libretro-style platform folder names to the canonical
        /// Games.Database platform identifiers used in URL paths.
        /// <para>
        /// Examples: "Microsoft - Xbox 360" → "Xbox 360", "Nintendo - Switch" → "Switch",
        /// "Sony - PlayStation 3" → "PS3".
        /// </para>
        /// Canonical names (e.g. "Xbox 360", "Switch") pass through unchanged.
        /// </summary>
        internal static string NormalizePlatform(string platform)
            => Models.PlatformHelper.NormalizePlatform(platform);

        /// <summary>
        /// Persistent disk-cache directory for platform game lists.
        /// Mirrors the browser's cache so the store loads instantly after the first fetch.
        /// </summary>
        private static readonly string DbCacheDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "GameOS", "GamesDbCache");

        /// <summary>How long a disk-cached platform file remains valid before a re-fetch.</summary>
        private static readonly TimeSpan DbCacheTtl = TimeSpan.FromHours(24);

        /// <summary>In-memory session cache: platform → game list (instant after first load).</summary>
        private static readonly Dictionary<string, List<DatabaseGame>> _dbMemoryCache =
            new(StringComparer.OrdinalIgnoreCase);

        /// <summary>Switch TitleID pattern: exactly 16 hexadecimal characters.</summary>
        private static readonly System.Text.RegularExpressions.Regex _switchTitleIdPattern =
            new(@"^[0-9A-Fa-f]{16}$", System.Text.RegularExpressions.RegexOptions.Compiled);

        private static List<DatabaseGame>? TryLoadDiskCache(string platform)
        {
            try
            {
                string file = Path.Combine(DbCacheDir, $"{platform}.json");
                if (!File.Exists(file)) return null;
                if (File.GetLastWriteTimeUtc(file) < DateTime.UtcNow - DbCacheTtl) return null;
                var opts = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };
                var games = JsonSerializer.Deserialize<List<DatabaseGame>>(File.ReadAllText(file), opts);
                return games?.Count > 0 ? games : null;
            }
            catch { return null; }
        }

        private static void SaveDiskCache(string platform, List<DatabaseGame> games)
        {
            try
            {
                Directory.CreateDirectory(DbCacheDir);
                string file = Path.Combine(DbCacheDir, $"{platform}.json");
                File.WriteAllText(file, JsonSerializer.Serialize(games,
                    new JsonSerializerOptions { WriteIndented = false }));
            }
            catch { }
        }

        /// <summary>
        /// Loads the disk-cached game list for <paramref name="platform"/> regardless of
        /// its age (TTL).  Used as an offline fallback in the Store view so the user can
        /// still browse previously-loaded platform catalogues without a network connection.
        /// Returns <c>null</c> when no cache file exists.
        /// </summary>
        public static List<DatabaseGame>? TryLoadStaleDiskCacheForStore(string platform)
        {
            try
            {
                platform = NormalizePlatform(platform);
                string file = Path.Combine(DbCacheDir, $"{platform}.json");
                if (!File.Exists(file)) return null;

                var opts  = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };
                var games = JsonSerializer.Deserialize<List<DatabaseGame>>(File.ReadAllText(file), opts);
                System.Diagnostics.Debug.WriteLine(
                    $"[GitHubDataService] Stale disk cache for {platform}: " +
                    $"{games?.Count ?? 0} games (last written {File.GetLastWriteTimeUtc(file):u}).");
                return games?.Count > 0 ? games : null;
            }
            catch { return null; }
        }

        /// <summary>
        /// Removes the cached game list for <paramref name="platform"/> from both the
        /// in-memory and disk caches so the next call to <see cref="FetchGamesDatabaseAsync"/>
        /// re-fetches fresh data from GitHub.
        /// </summary>
        public static void InvalidatePlatformCache(string platform)
        {
            lock (_dbMemoryCache)
                _dbMemoryCache.Remove(platform);

            try
            {
                string file = Path.Combine(DbCacheDir, $"{platform}.json");
                if (File.Exists(file)) File.Delete(file);
            }
            catch { }
        }

        /// <summary>
        /// Reads a JSON file from the public Koriebonx98/Games.Database repository.
        /// Returns the deserialized content and the file SHA (needed for future writes).
        /// Returns <c>(null, null)</c> if the file does not exist or cannot be read.
        /// </summary>
        public async Task<(T? Content, string? Sha)> ReadGamesDatabaseFileAsync<T>(
            string filePath, CancellationToken ct = default)
        {
            try
            {
                var url  = $"https://api.github.com/repos/Koriebonx98/Games.Database/contents/{Uri.EscapeDataString(filePath)}";
                var resp = await _http.GetAsync(url, ct);
                if (!resp.IsSuccessStatusCode) return (default, null);

                using var stream = await resp.Content.ReadAsStreamAsync(ct);
                var file = await JsonSerializer.DeserializeAsync<GitHubFileResponse>(stream, _jsonOpts, ct);
                if (file == null) return (default, null);

                var bytes   = Convert.FromBase64String(file.Content.Replace("\n", ""));
                var json    = Encoding.UTF8.GetString(bytes);
                var content = JsonSerializer.Deserialize<T>(json, _jsonOpts);
                return (content, file.Sha);
            }
            catch { return (default, null); }
        }

        /// <summary>
        /// Creates or overwrites a JSON file in the public Koriebonx98/Games.Database repository.
        /// Pass <paramref name="sha"/> when overwriting an existing file.
        /// </summary>
        public async Task WriteGamesDatabaseFileAsync(
            string filePath, object content, string message,
            string? sha = null, CancellationToken ct = default)
        {
            var json   = JsonSerializer.Serialize(content, _jsonOpts);
            var base64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(json));

            var body = new GitHubWriteBody
            {
                Message   = message,
                Content   = base64,
                Sha       = sha,
                Committer = new GitHubCommitter
                {
                    Name  = "Game.OS Bot",
                    Email = "game-os-bot@users.noreply.github.com"
                }
            };

            var url  = $"https://api.github.com/repos/Koriebonx98/Games.Database/contents/{Uri.EscapeDataString(filePath)}";
            var resp = await _http.PutAsJsonAsync(url, body, ct);

            if (!resp.IsSuccessStatusCode)
            {
                var err = await resp.Content.ReadAsStringAsync(ct);
                throw new GameOsException(
                    (int)resp.StatusCode,
                    $"GitHub Games.Database write error {(int)resp.StatusCode}: {err}");
            }
        }

        /// <summary>
        /// Checks the GitHub API to see whether the cached platform JSON files are
        /// up-to-date.  For each platform whose cached SHA differs from the current
        /// HEAD SHA on GitHub, the disk and in-memory caches are invalidated so the
        /// next <see cref="FetchGamesDatabaseAsync"/> call re-downloads fresh data.
        ///
        /// This mirrors the web app checking <c>?t=Date.now()</c> on every load;
        /// here we use a lightweight Contents API call (returns only metadata, not
        /// the full file body) to minimise bandwidth.
        /// </summary>
        public static async Task CheckForUpdatesAsync(
            string[]? platforms = null, CancellationToken ct = default)
        {
            platforms ??= GamesDbPlatforms;
            foreach (var platform in platforms)
            {
                try
                {
                    // GitHub Contents API returns the blob SHA for the file — tiny response
                    var metaUrl = $"https://api.github.com/repos/Koriebonx98/Games.Database/contents/{Uri.EscapeDataString(platform)}.Games.json";
                    using var req = new System.Net.Http.HttpRequestMessage(System.Net.Http.HttpMethod.Get, metaUrl);
                    req.Headers.UserAgent.ParseAdd("GameOS-Launcher/2.0");
                    req.Headers.Accept.ParseAdd("application/vnd.github.v3+json");

                    using var resp = await _rawHttp.SendAsync(req, ct);
                    if (!resp.IsSuccessStatusCode) continue;

                    var json = await resp.Content.ReadAsStringAsync(ct);
                    using var doc = JsonDocument.Parse(json);

                    if (!doc.RootElement.TryGetProperty("sha", out var shaEl)) continue;
                    var remoteSha = shaEl.GetString();
                    if (string.IsNullOrEmpty(remoteSha)) continue;

                    // Compare with stored SHA
                    var cachedSha = TryLoadCachedSha(platform);
                    if (!string.Equals(cachedSha, remoteSha, StringComparison.OrdinalIgnoreCase))
                    {
                        // Cache is stale — invalidate so the next fetch pulls fresh data
                        System.Diagnostics.Debug.WriteLine(
                            $"[GitHubDataService] {platform} cache is stale (remote SHA changed). Invalidating.");
                        InvalidatePlatformCache(platform);
                        SaveCachedSha(platform, remoteSha);
                    }
                }
                catch { /* best-effort — do not block startup on a network error */ }
            }
        }

        private static string? TryLoadCachedSha(string platform)
        {
            try
            {
                var path = Path.Combine(DbCacheDir, $"{platform}.sha");
                return File.Exists(path) ? File.ReadAllText(path).Trim() : null;
            }
            catch { return null; }
        }

        private static void SaveCachedSha(string platform, string sha)
        {
            try
            {
                Directory.CreateDirectory(DbCacheDir);
                File.WriteAllText(Path.Combine(DbCacheDir, $"{platform}.sha"), sha);
            }
            catch { }
        }

        /// <summary>
        /// Fetch all games for a given platform from the public Games.Database repository.
        /// Mirrors <c>fetchGamesDbPlatform(platform)</c> in script.js.
        /// Returns an empty list when the platform file does not exist (404).
        /// </summary>
        public static async Task<List<DatabaseGame>> FetchGamesDatabaseAsync(
            string platform, CancellationToken ct = default)
        {
            // Normalise verbose RetroArch-style names ("Microsoft - Xbox 360" → "Xbox 360")
            // so they map to the correct Games.Database URL and cache key.
            platform = NormalizePlatform(platform);

            // 1. In-memory cache — instant for platform switches within the same session
            lock (_dbMemoryCache)
            {
                if (_dbMemoryCache.TryGetValue(platform, out var mem))
                    return mem;
            }

            // 2. Disk cache — fast on subsequent app launches (avoids re-download)
            var disk = TryLoadDiskCache(platform);
            if (disk != null)
            {
                lock (_dbMemoryCache) _dbMemoryCache[platform] = disk;
                return disk;
            }

            // 3. Network fetch
            var url  = $"{GamesDbRawBase}/{Uri.EscapeDataString(platform)}.Games.json";
            var resp = await _rawHttp.GetAsync(url, ct);

            if (resp.StatusCode == System.Net.HttpStatusCode.NotFound)
                return new List<DatabaseGame>();

            if (!resp.IsSuccessStatusCode)
                throw new GameOsException(
                    (int)resp.StatusCode,
                    $"Failed to load {platform} games: HTTP {(int)resp.StatusCode}");

            using var stream = await resp.Content.ReadAsStreamAsync(ct);
            using var doc    = await JsonDocument.ParseAsync(stream, cancellationToken: ct);
            var root = doc.RootElement;

            // Detect the JSON format used by the Games.Database:
            //   { "Games": [...] }  — primary format
            //   { "games": [...] }  — alternate casing
            //   [...]               — root array
            // Mirrors the three-case detection in fetchGamesDbPlatform() (script.js).
            JsonElement gamesArray;
            if (root.ValueKind == JsonValueKind.Array)
            {
                gamesArray = root;
            }
            else if (root.ValueKind == JsonValueKind.Object &&
                     (root.TryGetProperty("Games", out gamesArray) ||
                      root.TryGetProperty("games", out gamesArray)))
            {
                // gamesArray is set by the first successful TryGetProperty call
            }
            else
            {
                return new List<DatabaseGame>();
            }

            var result = new List<DatabaseGame>();
            foreach (var item in gamesArray.EnumerateArray())
            {
                // Title — try multiple casings / field names to handle different platform JSON formats.
                // Switch and PS3 use "game_name"; Xbox 360 uses "title" (lowercase); PC/PS4 use "Title".
                // Mirrors: game.Title || game.game_name || game.title in script.js
                var title =
                    item.TryGetProperty("Title",     out var t)  && t.ValueKind  == JsonValueKind.String ? t.GetString()  :
                    item.TryGetProperty("game_name", out var t2) && t2.ValueKind == JsonValueKind.String ? t2.GetString() :
                    item.TryGetProperty("title",     out var t3) && t3.ValueKind == JsonValueKind.String ? t3.GetString() :
                    item.TryGetProperty("name",      out var t4) && t4.ValueKind == JsonValueKind.String ? t4.GetString() :
                    null;
                if (string.IsNullOrWhiteSpace(title))
                    continue; // skip non-game / empty entries

                // Cover URL — check CoverUrl, then image, then cover_url (mirrors getGameCoverUrl in script.js)
                string? coverUrl =
                    item.TryGetProperty("CoverUrl", out var cu)  && cu.ValueKind == JsonValueKind.String ? cu.GetString() :
                    item.TryGetProperty("image",    out var img) && img.ValueKind == JsonValueKind.String ? img.GetString() :
                    item.TryGetProperty("cover_url",out var cov) && cov.ValueKind == JsonValueKind.String ? cov.GetString() :
                    null;
                if (string.IsNullOrWhiteSpace(coverUrl)) coverUrl = null;

                // Description — check both casings (mirrors game.Description || game.description in script.js)
                string? description =
                    item.TryGetProperty("Description", out var d1) && d1.ValueKind == JsonValueKind.String ? d1.GetString() :
                    item.TryGetProperty("description", out var d2) && d2.ValueKind == JsonValueKind.String ? d2.GetString() :
                    null;
                // Treat empty strings as null so callers don't overwrite real descriptions with blanks
                if (string.IsNullOrWhiteSpace(description)) description = null;

                // Trailer — first element of the trailers array
                string? trailerUrl = null;
                if (item.TryGetProperty("trailers", out var tr) && tr.ValueKind == JsonValueKind.Array)
                {
                    foreach (var elem in tr.EnumerateArray())
                    {
                        if (elem.ValueKind == JsonValueKind.String)
                        { trailerUrl = elem.GetString(); break; }
                    }
                }

                // Achievements URL — check multiple field name variants used by different platform JSONs
                // (Switch/PS3 may use "achievements_url" while PC/PS4 use "achievementsUrl")
                string? achievementsUrl =
                    item.TryGetProperty("achievementsUrl",  out var au)  && au.ValueKind  == JsonValueKind.String ? au.GetString()  :
                    item.TryGetProperty("achievements_url", out var au2) && au2.ValueKind == JsonValueKind.String ? au2.GetString() :
                    item.TryGetProperty("AchievementsUrl",  out var au3) && au3.ValueKind == JsonValueKind.String ? au3.GetString() :
                    null;
                if (string.IsNullOrWhiteSpace(achievementsUrl)) achievementsUrl = null;

                string? exophaseUrl =
                    item.TryGetProperty("exophaseUrl",  out var ex1) && ex1.ValueKind == JsonValueKind.String ? ex1.GetString() :
                    item.TryGetProperty("exophase_url", out var ex2) && ex2.ValueKind == JsonValueKind.String ? ex2.GetString() :
                    item.TryGetProperty("ExophaseUrl",  out var ex3) && ex3.ValueKind == JsonValueKind.String ? ex3.GetString() :
                    null;
                if (string.IsNullOrWhiteSpace(exophaseUrl)) exophaseUrl = null;

                double igdbRating = 0;
                foreach (var rk in new[] { "igdb_rating", "igdbRating", "igdb_score", "IGDBRating" })
                    if (item.TryGetProperty(rk, out var rv))
                    {
                        double d = rv.ValueKind == JsonValueKind.Number ? rv.GetDouble()
                                 : rv.ValueKind == JsonValueKind.String && double.TryParse(rv.GetString(), System.Globalization.CultureInfo.InvariantCulture, out var pd) ? pd : 0;
                        if (d > 0) { igdbRating = d > 5 ? d / 20 : d; break; }
                    }

                // Store page URL — explicit field or construct from appid
                string? storePageUrl =
                    item.TryGetProperty("storeUrl",   out var su1) && su1.ValueKind == JsonValueKind.String ? su1.GetString() :
                    item.TryGetProperty("store_url",  out var su2) && su2.ValueKind == JsonValueKind.String ? su2.GetString() :
                    item.TryGetProperty("StoreUrl",   out var su3) && su3.ValueKind == JsonValueKind.String ? su3.GetString() :
                    null;

                // AppId (Steam) — construct store URL if not already set
                long? appId =
                    item.TryGetProperty("appid", out var aid) && aid.ValueKind == JsonValueKind.Number
                    ? aid.GetInt64() : null;
                if (string.IsNullOrEmpty(storePageUrl) && appId.HasValue && appId.Value > 0)
                    storePageUrl = $"https://store.steampowered.com/app/{appId.Value}/";

                // For PC Steam games that have an appId but no explicit cover URL, derive
                // the portrait cover from the Steam CDN (library_600x900 format).
                if (string.IsNullOrEmpty(coverUrl) && appId.HasValue && appId.Value > 0)
                    coverUrl = $"https://cdn.cloudflare.steamstatic.com/steam/apps/{appId.Value}/library_600x900.jpg";

                // Screenshots / background images
                List<string>? screenshots = null;
                if (item.TryGetProperty("background_images", out var bi) && bi.ValueKind == JsonValueKind.Array)
                {
                    screenshots = new List<string>();
                    foreach (var elem in bi.EnumerateArray())
                    {
                        if (elem.ValueKind == JsonValueKind.String)
                        {
                            var s = elem.GetString();
                            if (!string.IsNullOrEmpty(s)) screenshots.Add(s);
                        }
                    }
                    if (screenshots.Count == 0) screenshots = null;
                }

                // TitleID — mirrors: game.TitleID || game.title_id || game.titleid || game.id in script.js
                // and also supports "$TitleID" plus multi-ID arrays/strings used by some Xbox 360 entries.
                List<string> titleIds = ExtractTitleIds(item, appId);

                // For Switch games, TitleIDs must be exactly 16 hexadecimal characters.
                if (string.Equals(platform, "Switch", StringComparison.OrdinalIgnoreCase))
                    titleIds = titleIds.Where(id => _switchTitleIdPattern.IsMatch(id)).ToList();

                // Genre — Xbox 360 and some enriched databases include this field
                string? genre =
                    item.TryGetProperty("Genre",  out var gen1) && gen1.ValueKind == JsonValueKind.String ? gen1.GetString() :
                    item.TryGetProperty("genre",  out var gen2) && gen2.ValueKind == JsonValueKind.String ? gen2.GetString() :
                    null;
                if (string.IsNullOrWhiteSpace(genre)) genre = null;

                // Release year — extract from ReleaseDate ("2020-06-19" → "2020") or releaseDate field
                string? releaseYear = null;
                if (item.TryGetProperty("ReleaseDate", out var rd1) && rd1.ValueKind == JsonValueKind.String)
                {
                    var s = rd1.GetString();
                    if (!string.IsNullOrEmpty(s) && s.Length >= 4) releaseYear = s[..4];
                }
                else if (item.TryGetProperty("releaseDate", out var rd2) && rd2.ValueKind == JsonValueKind.String)
                {
                    var s = rd2.GetString();
                    if (!string.IsNullOrEmpty(s) && s.Length >= 4) releaseYear = s[..4];
                }
                else if (item.TryGetProperty("ReleaseYear", out var ry1))
                {
                    releaseYear = ry1.ValueKind == JsonValueKind.String  ? ry1.GetString() :
                                  ry1.ValueKind == JsonValueKind.Number  ? ry1.GetInt32().ToString() : null;
                }
                if (string.IsNullOrWhiteSpace(releaseYear)) releaseYear = null;

                // AlternateNames — used for fuzzy title matching
                // Mirrors: game.AlternateNames || game.alternate_names in script.js
                List<string>? alternateNames = null;
                var altProp = item.TryGetProperty("AlternateNames", out var an1) ? an1 :
                              item.TryGetProperty("alternate_names", out var an2) ? an2 : default;
                if (altProp.ValueKind == JsonValueKind.Array)
                {
                    foreach (var elem in altProp.EnumerateArray())
                    {
                        if (elem.ValueKind == JsonValueKind.String)
                        {
                            var s = elem.GetString();
                            if (!string.IsNullOrEmpty(s))
                            {
                                alternateNames ??= new List<string>();
                                alternateNames.Add(s);
                            }
                        }
                    }
                }

                // Categories (Exclusive / Coming Soon / Updated) and last-modified time, as used by the website shelves
                List<string>? categories = null;
                var catProp = item.TryGetProperty("categories", out var c1) ? c1 :
                              item.TryGetProperty("Categories", out var c2) ? c2 : default;
                if (catProp.ValueKind == JsonValueKind.Array)
                    categories = catProp.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.String)
                        .Select(e => e.GetString()!.Trim()).Where(x => x.Length > 0).ToList();
                else if (catProp.ValueKind == JsonValueKind.String)
                    categories = catProp.GetString()!.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
                if (categories is { Count: 0 }) categories = null;
                List<GameModEntry>? mods = null;
                if (item.TryGetProperty("mods", out var modsProp) && modsProp.ValueKind == JsonValueKind.Array)
                {
                    foreach (var m in modsProp.EnumerateArray())
                    {
                        if (m.ValueKind != JsonValueKind.Object) continue;
                        string mName = m.TryGetProperty("name", out var mn) && mn.ValueKind == JsonValueKind.String ? mn.GetString() ?? "" : "";
                        string mUrl  = m.TryGetProperty("url",  out var mu) && mu.ValueKind == JsonValueKind.String ? mu.GetString() ?? "" : "";
                        if (mUrl.Length == 0 || !Uri.TryCreate(mUrl, UriKind.Absolute, out var mUri) ||
                            (mUri.Scheme != Uri.UriSchemeHttp && mUri.Scheme != Uri.UriSchemeHttps)) continue;
                        var entry = new GameModEntry { Name = mName.Length > 0 ? mName : mUrl, Url = mUrl };
                        if (m.TryGetProperty("description", out var md) && md.ValueKind == JsonValueKind.String)
                            entry.Description = md.GetString() ?? "";
                        if (m.TryGetProperty("genres", out var mg) && mg.ValueKind == JsonValueKind.Array)
                            entry.Genres = mg.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.String)
                                .Select(x => x.GetString()!).Where(x => x.Length > 0).ToList();
                        (mods ??= new List<GameModEntry>()).Add(entry);
                    }
                }
                string? updatedAt = null;
                foreach (var key in new[] { "updated_at", "updated", "last_updated", "modified" })
                    if (item.TryGetProperty(key, out var u) && u.ValueKind == JsonValueKind.String) { updatedAt = u.GetString(); break; }

                if (titleIds.Count == 0)
                {
                    result.Add(new DatabaseGame
                    {
                        Title           = title,
                        TitleId         = null,
                        CoverUrl        = coverUrl,
                        AppId           = appId,
                        Description     = description,
                        TrailerUrl      = trailerUrl,
                        AchievementsUrl = achievementsUrl,
                        ExophaseUrl     = exophaseUrl,
                        IgdbRating      = igdbRating,
                        Screenshots     = screenshots,
                        StorePageUrl    = storePageUrl,
                        Genre           = genre,
                        ReleaseYear     = releaseYear,
                        AlternateNames  = alternateNames,
                        Categories      = categories,
                        Mods            = mods,
                        UpdatedAt       = updatedAt,
                    });
                }
                else
                {
                    foreach (string titleId in titleIds)
                    {
                        result.Add(new DatabaseGame
                        {
                            Title           = title,
                            TitleId         = titleId,
                            CoverUrl        = coverUrl,
                            AppId           = appId,
                            Description     = description,
                            TrailerUrl      = trailerUrl,
                            AchievementsUrl = achievementsUrl,
                            ExophaseUrl     = exophaseUrl,
                            IgdbRating      = igdbRating,
                            Screenshots     = screenshots,
                            StorePageUrl    = storePageUrl,
                            Genre           = genre,
                            ReleaseYear     = releaseYear,
                            AlternateNames  = alternateNames,
                            Categories      = categories,
                            Mods            = mods,
                            UpdatedAt       = updatedAt,
                        });
                    }
                }
            }

            // Store in both caches so future calls (same session or next launch) are instant
            lock (_dbMemoryCache) _dbMemoryCache[platform] = result;
            // Write to disk on a background thread; SaveDiskCache swallows all exceptions so
            // this fire-and-forget is intentional and safe — a failed write just means the
            // next launch re-fetches from the network.
            _ = Task.Run(() => SaveDiskCache(platform, result), CancellationToken.None);

            return result;
        }

        private static readonly char[] _titleIdSeparators = { ',', ';', '|', '/' };

        private static List<string> ExtractTitleIds(JsonElement item, long? appId)
        {
            var ids = new List<string>();

            void AddToken(string? value)
            {
                if (string.IsNullOrWhiteSpace(value)) return;

                foreach (string token in value.Split(_titleIdSeparators, StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
                {
                    if (!ids.Contains(token, StringComparer.OrdinalIgnoreCase))
                        ids.Add(token);
                }
            }

            void AddFromProperty(string key)
            {
                if (!item.TryGetProperty(key, out var value)) return;

                if (value.ValueKind == JsonValueKind.String)
                {
                    AddToken(value.GetString());
                    return;
                }

                if (value.ValueKind == JsonValueKind.Array)
                {
                    foreach (var element in value.EnumerateArray())
                    {
                        if (element.ValueKind == JsonValueKind.String)
                            AddToken(element.GetString());
                        else if (element.ValueKind == JsonValueKind.Number && element.TryGetInt64(out long numeric))
                            AddToken(numeric.ToString());
                    }
                    return;
                }

                if (value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out long number))
                    AddToken(number.ToString());
            }

            AddFromProperty("TitleID");
            AddFromProperty("TitleId");
            AddFromProperty("title_id");
            AddFromProperty("titleid");
            AddFromProperty("$TitleID");
            AddFromProperty("id");

            if (ids.Count == 0 && appId.HasValue)
                AddToken(appId.Value.ToString());

            return ids;
        }

        /// <summary>
        /// Synchronously looks up every cached TitleID for <paramref name="title"/> on
        /// <paramref name="platform"/> using only locally cached data.
        /// Returns an empty list when no matching entry is found or no cache exists.
        /// </summary>
        public static List<string> TryGetTitleIdsFromLocalCache(string platform, string title)
        {
            if (string.IsNullOrWhiteSpace(title)) return new();
            platform = NormalizePlatform(platform);

            var games = TryLoadCachedGames(platform);
            if (games == null || games.Count == 0) return new();

            return FindGamesByTitle(games, title)
                .Select(g => g.TitleId?.Trim())
                .Where(id => !string.IsNullOrWhiteSpace(id))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Cast<string>()
                .ToList();
        }

        /// <summary>
        /// Synchronously looks up the first cached TitleID for <paramref name="title"/> on
        /// <paramref name="platform"/> using only locally cached data.
        /// Returns <c>null</c> when no matching entry is found or no cache exists.
        /// </summary>
        public static string? TryGetTitleIdFromLocalCache(string platform, string title)
            => TryGetTitleIdsFromLocalCache(platform, title).FirstOrDefault();

        /// <summary>
        /// Checks whether <paramref name="titleId"/> already exists in the local
        /// Games.Database cache for <paramref name="platform"/>.
        /// Returns <c>false</c> when no cache data is available (to be safe, treats
        /// "unknown" as already present to avoid accidental duplicates).
        /// </summary>
        public static bool IsTitleIdInLocalCache(string platform, string titleId)
        {
            if (string.IsNullOrWhiteSpace(titleId)) return false;
            platform = NormalizePlatform(platform);

            var games = TryLoadCachedGames(platform);

            if (games == null || games.Count == 0) return false;
            return games.Any(g =>
                string.Equals(g.TitleId, titleId, StringComparison.OrdinalIgnoreCase));
        }

        private static List<DatabaseGame>? TryLoadCachedGames(string platform)
        {
            List<DatabaseGame>? games;
            lock (_dbMemoryCache)
                _dbMemoryCache.TryGetValue(platform, out games);

            if (games != null && games.Count > 0)
                return games;

            try
            {
                string file = Path.Combine(DbCacheDir, $"{platform}.json");
                if (File.Exists(file))
                {
                    var opts = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };
                    return JsonSerializer.Deserialize<List<DatabaseGame>>(File.ReadAllText(file), opts);
                }
            }
            catch { /* best-effort — a corrupt or unreadable cache file is not fatal */ }

            return null;
        }

        /// <summary>Cached database entries that are the same game as <paramref name="title"/> (brands, "Game, The", editions and acronyms ignored), best first.</summary>
        public static List<(DatabaseGame Game, double Score)> FindSimilarGames(string platform, string title, int max = 5)
        {
            var games = TryLoadCachedGames(NormalizePlatform(platform));
            return games == null ? new() : GameTitleMatcher.FindMatches(games, title, max);
        }

        private static IEnumerable<DatabaseGame> FindGamesByTitle(IEnumerable<DatabaseGame> games, string title)
        {
            string normalized = System.Text.RegularExpressions.Regex.Replace(
                title, @"^(.+?) - (.+)$", "$1: $2");
            string stripped = Models.PlatformHelper.StripSpecialSymbols(title);

            bool Matches(string? candidate)
            {
                if (string.IsNullOrWhiteSpace(candidate)) return false;
                return string.Equals(candidate, title, StringComparison.OrdinalIgnoreCase)
                    || string.Equals(candidate, normalized, StringComparison.OrdinalIgnoreCase)
                    || string.Equals(
                        Models.PlatformHelper.StripSpecialSymbols(candidate),
                        stripped,
                        StringComparison.OrdinalIgnoreCase);
            }

            return games.Where(g =>
                Matches(g.Title) || (g.AlternateNames?.Any(Matches) ?? false));
        }

        // ── Steam game contribution to public Games.Database ─────────────────

        /// <summary>
        /// Triggers the <c>add-user-steam-games</c> workflow in this repository via
        /// the GitHub Actions <c>workflow_dispatch</c> API so new Steam games are added
        /// to the Games.Database in a serialised, conflict-free way by the CI runner.
        /// Falls back gracefully (logs the failure) if the token is absent or the
        /// workflow is not available.
        /// </summary>
        public async Task TriggerAddGamesWorkflowAsync(
            IReadOnlyList<SteamOwnedGame> newGames, CancellationToken ct = default)
        {
            if (newGames.Count == 0 || GitHubToken == null) return;

            // Build a compact array of {title, appid} objects for the workflow input
            var gamesPayload = newGames.Select(g => new { title = g.Name, appid = g.AppId }).ToList();
            string gamesJson = System.Text.Json.JsonSerializer.Serialize(gamesPayload,
                new System.Text.Json.JsonSerializerOptions { WriteIndented = false });

            // Truncate to GitHub's 65 536-byte workflow input limit (each entry ~40 bytes)
            // by capping at 1 000 games; typical API response is well under this limit.
            if (gamesJson.Length > 60_000)
            {
                gamesPayload = gamesPayload.Take(1_000).ToList();
                gamesJson = System.Text.Json.JsonSerializer.Serialize(gamesPayload,
                    new System.Text.Json.JsonSerializerOptions { WriteIndented = false });
            }

            // POST /repos/{owner}/{repo}/actions/workflows/{workflow_file}/dispatches
            string url = $"https://api.github.com/repos/{DataRepoOwner}/Game.OS.Userdata" +
                         "/actions/workflows/add-user-steam-games.yml/dispatches";

            var payload = new
            {
                @ref   = "main",
                inputs = new { games_json = gamesJson },
            };

            try
            {
                using var req = new HttpRequestMessage(HttpMethod.Post, url)
                {
                    Content = JsonContent.Create(payload),
                };
                req.Headers.Authorization =
                    new AuthenticationHeaderValue("Bearer", GitHubToken);
                req.Headers.Accept.ParseAdd("application/vnd.github+json");
                req.Headers.Add("X-GitHub-Api-Version", "2022-11-28");

                using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
                if (resp.IsSuccessStatusCode)
                    DevLogService.Log(
                        $"[GamesDB] Triggered add-user-steam-games workflow for {newGames.Count} game(s).");
                else
                {
                    string err = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                    DevLogService.Log(
                        $"[GamesDB] Workflow dispatch returned {(int)resp.StatusCode}: {err}");
                }
            }
            catch (Exception ex)
            {
                DevLogService.Log($"[GamesDB] TriggerAddGamesWorkflowAsync failed: {ex.Message}");
            }
        }

        /// <summary>
        /// Contributes new Steam PC games to the public Games.Database <c>PC.Games.json</c>
        /// when they are not already present (checked by AppId and title).
        /// First attempts to trigger the <c>add-user-steam-games</c> GitHub Actions workflow
        /// (serialised, conflict-free); falls back to a direct file update when the token
        /// does not have Actions: Write permission (e.g. a read-only token).
        /// Best-effort: failures are logged but never thrown to the caller.
        /// </summary>
        public async Task ContributeSteamGamesToDatabaseAsync(
            IReadOnlyList<SteamOwnedGame> newGames, CancellationToken ct = default)
        {
            if (newGames.Count == 0) return;

            // Filter to games that are absent from the in-memory/disk cache
            var toContribute = new List<SteamOwnedGame>();
            lock (_dbMemoryCache)
            {
                if (_dbMemoryCache.TryGetValue("PC", out var cached))
                {
                    var existingIds = new HashSet<long>(
                        cached.Where(g => g.AppId.HasValue).Select(g => g.AppId!.Value));
                    var existingTitles = new HashSet<string>(
                        cached.Select(g => g.Title ?? ""), StringComparer.OrdinalIgnoreCase);
                    toContribute = newGames
                        .Where(g => g.AppId > 0 &&
                                    !existingIds.Contains(g.AppId) &&
                                    !existingTitles.Contains(g.Name))
                        .ToList();
                }
                else
                {
                    // Cache not populated yet — proceed with the full list; duplicates will
                    // be caught by the in-file check below.
                    toContribute = newGames.Where(g => g.AppId > 0).ToList();
                }
            }

            if (toContribute.Count == 0) return;

            // ── Preferred path: trigger the CI workflow (serialised, conflict-free) ──
            // The workflow accepts a JSON list of {title, appid} objects and does the
            // read-modify-write inside a GitHub Actions runner, avoiding race conditions
            // between concurrent launcher instances.
            bool workflowTriggered = false;
            if (GitHubToken != null)
            {
                try
                {
                    await TriggerAddGamesWorkflowAsync(toContribute, ct).ConfigureAwait(false);
                    workflowTriggered = true;
                    DevLogService.Log(
                        $"[GamesDB] Dispatched workflow for {toContribute.Count} new game(s) " +
                        "— skipping direct write.");
                }
                catch { /* fall through to direct write below */ }
            }

            if (workflowTriggered) return;

            // ── Fallback: direct file update (read-modify-write against GitHub Contents API) ──
            const string filePath = "PC.Games.json";
            string? rawJson = null;
            string? sha = null;

            try
            {
                var url = $"https://api.github.com/repos/Koriebonx98/Games.Database/contents/{Uri.EscapeDataString(filePath)}";
                var resp = await _http.GetAsync(url, ct).ConfigureAwait(false);
                if (!resp.IsSuccessStatusCode) return;

                var file = await resp.Content
                    .ReadFromJsonAsync<GitHubFileResponse>(cancellationToken: ct)
                    .ConfigureAwait(false);
                if (file == null) return;

                var bytes = Convert.FromBase64String(file.Content.Replace("\n", ""));
                rawJson = System.Text.Encoding.UTF8.GetString(bytes);
                sha     = file.Sha;
            }
            catch (Exception ex)
            {
                DevLogService.Log($"[GamesDB] Could not read PC.Games.json: {ex.Message}");
                return;
            }

            System.Text.Json.Nodes.JsonNode? root;
            try { root = System.Text.Json.Nodes.JsonNode.Parse(rawJson ?? "null"); }
            catch (System.Text.Json.JsonException ex)
            {
                DevLogService.Log($"[GamesDB] Could not parse PC.Games.json: {ex.Message}");
                return;
            }

            System.Text.Json.Nodes.JsonArray? gamesArray;
            bool isRootArray = root is System.Text.Json.Nodes.JsonArray;
            if (isRootArray)
            {
                gamesArray = (System.Text.Json.Nodes.JsonArray)root!;
            }
            else if (root is System.Text.Json.Nodes.JsonObject obj)
            {
                gamesArray = (obj["Games"] ?? obj["games"]) as System.Text.Json.Nodes.JsonArray;
                if (gamesArray == null) return;
            }
            else return;

            // Build in-file duplicate sets
            var existingFileIds    = new HashSet<long>();
            var existingFileTitles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var item in gamesArray)
            {
                if (item is not System.Text.Json.Nodes.JsonObject entry) continue;
                if (entry["appid"] is System.Text.Json.Nodes.JsonValue av &&
                    av.TryGetValue<long>(out var id)) existingFileIds.Add(id);
                var t = entry["Title"]?.GetValue<string?>()
                     ?? entry["title"]?.GetValue<string?>();
                if (!string.IsNullOrEmpty(t)) existingFileTitles.Add(t);
            }

            int added = 0;
            foreach (var sg in toContribute)
            {
                if (existingFileIds.Contains(sg.AppId) ||
                    existingFileTitles.Contains(sg.Name)) continue;

                gamesArray.Add(new System.Text.Json.Nodes.JsonObject
                {
                    ["Title"] = sg.Name,
                    ["appid"] = sg.AppId,
                });
                existingFileIds.Add(sg.AppId);
                existingFileTitles.Add(sg.Name);
                added++;
            }

            if (added == 0) return;

            try
            {
                // Serialize the root node (contains the updated games array in-place)
                object toWrite = isRootArray ? (object)gamesArray : root!;
                await WriteGamesDatabaseFileAsync(
                    filePath, toWrite,
                    $"Add {added} Steam PC game(s) contributed via user import",
                    sha, ct).ConfigureAwait(false);

                // Invalidate cache so the next FetchGamesDatabaseAsync re-downloads fresh data
                InvalidatePlatformCache("PC");
                DevLogService.Log($"[GamesDB] Contributed {added} new Steam PC game(s) to PC.Games.json.");
            }
            catch (Exception ex)
            {
                DevLogService.Log($"[GamesDB] Failed to write PC.Games.json contributions: {ex.Message}");
            }
        }

        /// <summary>
        /// Basic legitimacy check for a local ROM before it is queued for contribution:
        /// supported platform, plausible title, game-sized disc/cartridge image, and a
        /// well-formed title ID when one was detected.
        /// </summary>
        public static bool IsLegitRom(Models.LocalRom rom)
        {
            if (rom == null || string.IsNullOrWhiteSpace(rom.Title) || rom.Title.Trim().Length < 3) return false;
            if (!rom.Title.Any(char.IsLetterOrDigit)) return false;
            string platform = NormalizePlatform(rom.Platform);
            if (platform == "PC" || PlatformToDbFolder(platform) == null) return false;
            if (rom.SizeBytes < 1_048_576) return false; // too small to be a real game image
            string[] okTypes = { "iso", "bin", "cue", "chd", "img", "mdf", "nrg", "cso", "zso", "pkg",
                                 "nsp", "xci", "wbfs", "rvz", "gcm", "xex", "god", "zar", "7z", "zip", "rar" };
            if (!string.IsNullOrEmpty(rom.FileType) &&
                !okTypes.Contains(rom.FileType.TrimStart('.').ToLowerInvariant())) return false;
            if (!string.IsNullOrEmpty(rom.TitleId) && !System.Text.RegularExpressions.Regex.IsMatch(
                    rom.TitleId, @"^[A-Za-z0-9_\-\.]{4,20}$")) return false;
            return true;
        }

        /// <summary>True when the ROM is not already in the (cached or fetched) platform database.</summary>
        public static async Task<bool> IsMissingFromDatabaseAsync(
            Models.LocalRom rom, CancellationToken ct = default)
        {
            var db = await FetchGamesDatabaseAsync(rom.Platform, ct).ConfigureAwait(false);
            string norm = NormalizeTitleForMatch(rom.Title);
            return !db.Any(g =>
                (!string.IsNullOrEmpty(rom.TitleId) &&
                 string.Equals(g.TitleId, rom.TitleId, StringComparison.OrdinalIgnoreCase)) ||
                NormalizeTitleForMatch(g.Title ?? "") == norm ||
                (g.AlternateNames?.Any(a => NormalizeTitleForMatch(a) == norm) ?? false));
        }

        private static readonly HttpClient _verifyHttp = CreateVerifyHttp();
        private static HttpClient CreateVerifyHttp()
        {
            var c = new HttpClient { Timeout = TimeSpan.FromSeconds(15) };
            c.DefaultRequestHeaders.UserAgent.ParseAdd("GameOS-Launcher/1.0 (game verification)");
            return c;
        }

        private static string[] PlatformSearchNames(string platform) => NormalizePlatform(platform) switch
        {
            "PS1"      => new[] { "PlayStation (console)", "PlayStation", "PS1" },
            "PS2"      => new[] { "PlayStation 2", "PS2" },
            "PS3"      => new[] { "PlayStation 3", "PS3" },
            "PS4"      => new[] { "PlayStation 4", "PS4" },
            "PS5"      => new[] { "PlayStation 5", "PS5" },
            "PSP"      => new[] { "PlayStation Portable", "PSP" },
            "PS Vita"  => new[] { "PlayStation Vita", "PS Vita" },
            "Xbox 360" => new[] { "Xbox 360" },
            "Xbox One" => new[] { "Xbox One" },
            "Switch"   => new[] { "Nintendo Switch", "Switch" },
            var p      => new[] { p },
        };

        /// <summary>
        /// Online proof that a ROM is a real game on its platform: searches Wikipedia (no API key)
        /// for a video-game article whose title matches and whose intro mentions the platform.
        /// Returns the proof (article URL + short description) or <c>null</c> when not verified.
        /// Throws on network failure so callers can retry later instead of rejecting the game.
        /// </summary>
        public static async Task<(string Url, string Description)?> VerifyGameOnlineAsync(
            string platform, string title, CancellationToken ct = default)
        {
            string wanted = NormalizeTitleForMatch(title);
            if (wanted.Length < 3) return null;
            string platName = PlatformSearchNames(platform)[0];
            string q = Uri.EscapeDataString($"{title} {platName} video game");
            string url = "https://en.wikipedia.org/w/api.php?action=query&format=json&generator=search" +
                         $"&gsrsearch={q}&gsrlimit=5&prop=extracts%7Cinfo&exintro=1&explaintext=1&exlimit=max&inprop=url";
            using var resp = await _verifyHttp.GetAsync(url, ct).ConfigureAwait(false);
            resp.EnsureSuccessStatusCode();
            using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false));
            if (!doc.RootElement.TryGetProperty("query", out var qr) ||
                !qr.TryGetProperty("pages", out var pages)) return null;

            foreach (var page in pages.EnumerateObject())
            {
                var pg = page.Value;
                string pTitle = pg.TryGetProperty("title", out var t) ? t.GetString() ?? "" : "";
                string extract = pg.TryGetProperty("extract", out var e) ? e.GetString() ?? "" : "";
                string pageUrl = pg.TryGetProperty("fullurl", out var u) ? u.GetString() ?? "" : "";
                string bare = System.Text.RegularExpressions.Regex.Replace(pTitle, @"\s*\(.*?\)\s*$", "");
                if (NormalizeTitleForMatch(bare) != wanted) continue;
                if (extract.IndexOf("video game", StringComparison.OrdinalIgnoreCase) < 0) continue;
                if (!PlatformSearchNames(platform).Any(n =>
                        extract.IndexOf(n, StringComparison.OrdinalIgnoreCase) >= 0)) continue;
                if (!pageUrl.StartsWith("https://en.wikipedia.org/", StringComparison.Ordinal)) continue;
                string desc = extract.Split('\n')[0].Trim();
                if (desc.Length > 500) desc = desc[..500].TrimEnd() + "…";
                return (pageUrl, desc);
            }
            return null;
        }

        private static string NormalizeTitleForMatch(string t)
            => new string(t.Where(char.IsLetterOrDigit).ToArray()).ToLowerInvariant();

        /// <summary>A game submitted to the Games.Database queue (any platform / store).</summary>
        public record QueuedGame(
            string Key, string Platform, string Title, string? TitleId, string? Description,
            string? SourceUrl, string? Store = null, string? StoreId = null, long AppId = 0,
            Dictionary<string, object?>? Meta = null);

        /// <summary>
        /// Submits games as create-only files under <c>Queue/Games/{Platform}/</c> in Games.Database.
        /// The scheduled <c>process-db-queue</c> workflow (every 2 hours) merges them into each
        /// <c>{Platform}.Games.json</c>: adds missing games, merges stores of the same game and
        /// fills empty metadata. Returns the keys that were submitted (or already queued).
        /// </summary>
        public async Task<HashSet<string>> SubmitGamesToQueueAsync(
            IReadOnlyList<QueuedGame> games, CancellationToken ct = default)
        {
            var submitted = new HashSet<string>();
            foreach (var r in games)
            {
                if (ct.IsCancellationRequested) break;
                string platform = NormalizePlatform(r.Platform);
                string hash = Convert.ToHexString(
                    System.Security.Cryptography.SHA1.HashData(Encoding.UTF8.GetBytes(r.Key))).ToLowerInvariant()[..16];
                string path = $"Queue/Games/{platform}/{hash}.json";
                try
                {
                    var (existing, sha) = await ReadGamesDatabaseFileAsync<object>(path, ct).ConfigureAwait(false);
                    if (existing == null && sha == null)
                    {
                        var entry = new
                        {
                            Platform = platform,
                            Title = r.Title,
                            TitleID = r.TitleId,
                            Description = r.Description,
                            StorePageUrl = r.SourceUrl,
                            Store = r.Store,
                            StoreId = r.StoreId,
                            AppId = r.AppId > 0 ? r.AppId : (long?)null,
                            Meta = r.Meta,
                            SubmittedUtc = DateTime.UtcNow.ToString("o"),
                        };
                        await WriteGamesDatabaseFileAsync(path, entry,
                            $"Queue {platform} game: {r.Title}", null, ct).ConfigureAwait(false);
                    }
                    submitted.Add(r.Key);
                    await Task.Delay(500, ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException) { break; }
                catch (Exception ex)
                {
                    DevLogService.Log($"[GamesDB] Queueing '{r.Title}' ({platform}) failed: {ex.Message}");
                }
            }
            if (submitted.Count > 0)
                DevLogService.Log($"[GamesDB] Queued {submitted.Count} game(s) for the next database update.");
            return submitted;
        }

        public enum DbPresence { Unknown, Missing, MissingStore, Complete }

        /// <summary>
        /// Checks the cached PC games database (editions ignored): <see cref="DbPresence.Complete"/> when the game already
        /// lists this store's URL, <see cref="DbPresence.MissingStore"/> when it exists without it, <see cref="DbPresence.Missing"/>
        /// when absent and <see cref="DbPresence.Unknown"/> when the database has not been loaded yet.
        /// </summary>
        public static DbPresence CheckPcGame(string title, string storeUrlHost)
        {
            string norm = DatabaseContributionQueue.NormalizeTitle(title);
            lock (_dbMemoryCache)
            {
                if (!_dbMemoryCache.TryGetValue("PC", out var cached) || cached.Count == 0) return DbPresence.Unknown;
                var hit = cached.FirstOrDefault(g =>
                    DatabaseContributionQueue.NormalizeTitle(g.Title) == norm ||
                    (g.AlternateNames?.Any(a => DatabaseContributionQueue.NormalizeTitle(a) == norm) ?? false))
                    ?? cached.FirstOrDefault(g => GameTitleMatcher.Score(title, g) >= 0.9);
                if (hit == null) return DbPresence.Missing;
                bool hasStore = !string.IsNullOrEmpty(storeUrlHost) &&
                    (hit.StorePageUrl ?? "").Contains(storeUrlHost, StringComparison.OrdinalIgnoreCase);
                return hasStore ? DbPresence.Complete : DbPresence.MissingStore;
            }
        }

        /// <summary>Drops Steam games already present in the cached PC database.</summary>
        public IReadOnlyList<SteamOwnedGame> FilterKnownSteamGames(IReadOnlyList<SteamOwnedGame> games)
        {
            lock (_dbMemoryCache)
            {
                if (!_dbMemoryCache.TryGetValue("PC", out var cached)) return games;
                var ids = new HashSet<long>(cached.Where(g => g.AppId.HasValue).Select(g => g.AppId!.Value));
                var titles = new HashSet<string>(cached.Select(g => g.Title ?? ""), StringComparer.OrdinalIgnoreCase);
                return games.Where(g => !ids.Contains(g.AppId) && !titles.Contains(g.Name)).ToList();
            }
        }

        /// <summary>
        /// Uploads the full achievement schema for a Steam game to
        /// <c>Data/PC/Games/{appId}/achievements.json</c> in the Games.Database repository.
        /// Returns the raw URL to the uploaded file on success, or <c>null</c> on failure.
        /// If an achievements file already exists it is not overwritten.
        /// </summary>
        public async Task<string?> UploadSteamAchievementsToDatabaseAsync(
            int appId, string gameTitle, IReadOnlyList<SteamSchemaAchievement> achievements,
            CancellationToken ct = default)
        {
            if (achievements.Count == 0 || appId <= 0) return null;

            // Format understood by FetchAndDisplayAchievementsAsync:
            // [{ "achievementId": "...", "name": "...", "description": "...", "iconUrl": "..." }]
            var dbAchievements = achievements.Select(a => new
            {
                achievementId = a.ApiName,
                name          = string.IsNullOrWhiteSpace(a.DisplayName) ? a.ApiName : a.DisplayName,
                description   = a.Description,
                iconUrl       = string.IsNullOrEmpty(a.Icon) ? null : a.Icon,
            }).ToList();

            string filePath = $"Data/PC/Games/{appId}/achievements.json";
            string achUrl   = $"{GamesDbRawBase}/Data/PC/Games/{appId}/achievements.json";

            // Queue the upload: a background task flushes the queue in one batch every few
            // minutes (create-only, de-duplicated by path) to reduce GitHub write traffic.
            bool queued = DatabaseContributionQueue.EnqueueFile(
                filePath, dbAchievements,
                $"Add Steam achievements for {gameTitle} (AppId {appId})");
            DevLogService.Log(queued
                ? $"[GamesDB] Queued {achievements.Count} achievements for '{gameTitle}' (AppId {appId})."
                : $"[GamesDB] Achievements for '{gameTitle}' (AppId {appId}) already queued.");
            await Task.CompletedTask;
            return achUrl;
        }

        // ── Review upload to Games.Database ──────────────────────────────────

        /// <summary>
        /// Maps a canonical platform name (e.g. "Switch", "PS3") to the corresponding
        /// folder name used in the Games.Database Data/ directory.
        /// </summary>
        internal static string? PlatformToDbFolder(string platform)
            => NormalizePlatform(platform) switch
            {
                "Switch"   => "Nintendo - Switch",
                "PS3"      => "Sony - PlayStation 3",
                "PS4"      => "Sony - PlayStation 4",
                "PS5"      => "Sony - PlayStation 5",
                "PS1"      => "Sony - PlayStation",
                "PS2"      => "Sony - PlayStation 2",
                "PSP"      => "Sony - PSP",
                "PS Vita"  => "Sony - PS Vita",
                "Xbox 360" => "Microsoft - Xbox 360",
                "Xbox One" => "Microsoft - Xbox One",
                "PC"       => "PC",
                _          => null,
            };

        /// <summary>
        /// Sanitizes a string for use as a folder name in Games.Database
        /// by replacing file-system-unsafe characters with underscores.
        /// </summary>
        private static string SanitizeDbFolderName(string name)
        {
            foreach (char c in Path.GetInvalidFileNameChars())
                name = name.Replace(c, '_');
            return name;
        }

        /// <summary>
        /// Uploads a single user review for a game to the public Games.Database repository,
        /// storing it at <c>Data/{platformFolder}/Games/{titleId}/reviews.json</c>.
        ///
        /// The list is read first so existing reviews (including other users') are preserved.
        /// Any previous review by the same username is replaced (one review per user per game).
        /// </summary>
        /// <param name="platform">Canonical platform name (e.g. "Switch", "PC", "Xbox 360").</param>
        /// <param name="titleId">
        /// The game's title ID (e.g. a 16-hex Switch TitleID or BLUS serial).
        /// When <c>null</c> or empty, <paramref name="gameTitle"/> is used as the folder name.
        /// </param>
        /// <param name="gameTitle">Display title, used as the folder name when no title ID is available.</param>
        /// <param name="review">The review to add or replace.</param>
        /// <param name="ct">Cancellation token.</param>
        public async Task UploadReviewToDatabaseAsync(
            string platform, string? titleId, string gameTitle,
            Models.GameReview review, CancellationToken ct = default)
        {
            string? folder = PlatformToDbFolder(platform);
            if (folder == null)
            {
                DevLogService.Log($"[ReviewDb] Unknown platform '{platform}' — skipping upload.");
                return;
            }

            string idSegment = !string.IsNullOrWhiteSpace(titleId)
                ? titleId.Trim()
                : SanitizeDbFolderName(gameTitle);

            if (string.IsNullOrWhiteSpace(idSegment))
            {
                DevLogService.Log("[ReviewDb] Cannot determine game folder — skipping upload.");
                return;
            }

            string filePath = $"Data/{folder}/Games/{idSegment}/reviews.json";
            DevLogService.Log($"[ReviewDb] Uploading review by '{review.Username}' to {filePath}…");

            try
            {
                List<Models.GameReview>? reviews;
                string? sha;
                (reviews, sha) = await ReadGamesDatabaseFileAsync<List<Models.GameReview>>(filePath, ct);
                reviews ??= new List<Models.GameReview>();

                reviews.RemoveAll(r =>
                    string.Equals(r.Username, review.Username, StringComparison.OrdinalIgnoreCase));
                reviews.Add(review);

                await WriteGamesDatabaseFileAsync(
                    filePath, reviews,
                    $"Review: {review.Username} rated '{gameTitle}' {review.Rating}/5",
                    sha, ct);

                DevLogService.Log($"[ReviewDb] Successfully uploaded review for '{gameTitle}'.");
            }
            catch (Exception ex)
            {
                DevLogService.Log($"[ReviewDb] Failed to upload review for '{gameTitle}': {ex.Message}");
            }
        }

        // ── Controller profile upload to Games.Database ───────────────────────

        /// <summary>
        /// Uploads a controller profile to the public Games.Database repository at
        /// <c>Data/{platformFolder}/Games/{titleId}/controller-profiles.json</c>.
        ///
        /// Any existing profile from the same author with the same name is replaced;
        /// all other profiles are preserved so community contributions accumulate.
        /// The stored entry includes the author username, profile name, and description
        /// exactly as submitted.
        /// </summary>
        /// <param name="platform">Canonical platform name (e.g. "Switch", "PC").</param>
        /// <param name="titleId">
        /// The game's title ID used as the folder name under <c>Games/</c>.
        /// Falls back to a sanitised <paramref name="gameTitle"/> when <c>null</c> or empty.
        /// </param>
        /// <param name="gameTitle">Display title (used as folder name when no title ID).</param>
        /// <param name="profile">The profile to upload; must have Author, ProfileName, Description set.</param>
        /// <param name="ct">Cancellation token.</param>
        public async Task UploadControllerProfileToDatabaseAsync(
            string platform, string? titleId, string gameTitle,
            Models.ControllerProfile profile, CancellationToken ct = default)
        {
            string? folder = PlatformToDbFolder(platform);
            if (folder == null)
            {
                DevLogService.Log($"[ControllerProfileDb] Unknown platform '{platform}' — skipping upload.");
                return;
            }

            string idSegment = !string.IsNullOrWhiteSpace(titleId)
                ? titleId.Trim()
                : SanitizeDbFolderName(gameTitle);

            if (string.IsNullOrWhiteSpace(idSegment))
            {
                DevLogService.Log("[ControllerProfileDb] Cannot determine game folder — skipping upload.");
                return;
            }

            string filePath = $"Data/{folder}/Games/{idSegment}/controller-profiles.json";
            DevLogService.Log(
                $"[ControllerProfileDb] Uploading profile '{profile.ProfileName}' " +
                $"by '{profile.Author}' to {filePath}…");

            try
            {
                List<Models.ControllerProfile>? existing;
                string? sha;
                (existing, sha) = await ReadGamesDatabaseFileAsync<List<Models.ControllerProfile>>(filePath, ct);
                existing ??= new List<Models.ControllerProfile>();

                // Replace any profile with the same name from the same author
                existing.RemoveAll(p =>
                    string.Equals(p.ProfileName, profile.ProfileName, StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(p.Author,      profile.Author,      StringComparison.OrdinalIgnoreCase));
                existing.Add(profile);

                await WriteGamesDatabaseFileAsync(
                    filePath, existing,
                    $"Controller profile: '{profile.ProfileName}' by {profile.Author} for '{gameTitle}'",
                    sha, ct);

                DevLogService.Log(
                    $"[ControllerProfileDb] Successfully uploaded profile for '{gameTitle}'.");
            }
            catch (Exception ex)
            {
                DevLogService.Log(
                    $"[ControllerProfileDb] Failed to upload profile for '{gameTitle}': {ex.Message}");
                throw;
            }
        }

        // ── Controller profile sync to/from private user data repo ───────────

        /// <summary>
        /// Syncs the user's local controller profiles for a game to their private cloud repo.
        /// Path: <c>accounts/{username}/ControllerProfiles/{platform}/{titleKey}/profiles.json</c>
        /// </summary>
        public async Task SyncUserControllerProfilesAsync(
            string username, string platform, string titleKey,
            IEnumerable<Models.ControllerProfile> profiles,
            CancellationToken ct = default)
        {
            string userLower    = username.ToLowerInvariant();
            string platformKey  = string.IsNullOrWhiteSpace(platform)
                ? "Unknown" : platform.Replace(' ', '_');
            string titleKeySafe = SanitizeDbFolderName(titleKey);
            string path = $"accounts/{userLower}/ControllerProfiles/{platformKey}/{titleKeySafe}/profiles.json";

            DevLogService.Log($"[ControllerProfileSync] Syncing profiles for '{titleKey}' ({platform}) to cloud…");

            try
            {
                string? sha;
                (_, sha) = await ReadFileAsync<object>(path, ct);

                var list = profiles.ToList();
                await WriteFileAsync(path, list,
                    $"Sync controller profiles for {platform}/{titleKey}",
                    sha, ct);

                DevLogService.Log($"[ControllerProfileSync] Synced {list.Count} profile(s) for '{titleKey}'.");
            }
            catch (Exception ex)
            {
                DevLogService.Log($"[ControllerProfileSync] Sync failed for '{titleKey}': {ex.Message}");
                throw;
            }
        }

        /// <summary>
        /// Loads controller profiles for a game from the user's private cloud repo.
        /// Returns an empty list when no profiles exist in the cloud yet.
        /// Path: <c>accounts/{username}/ControllerProfiles/{platform}/{titleKey}/profiles.json</c>
        /// </summary>
        public async Task<List<Models.ControllerProfile>> LoadUserControllerProfilesAsync(
            string username, string platform, string titleKey,
            CancellationToken ct = default)
        {
            string userLower    = username.ToLowerInvariant();
            string platformKey  = string.IsNullOrWhiteSpace(platform)
                ? "Unknown" : platform.Replace(' ', '_');
            string titleKeySafe = SanitizeDbFolderName(titleKey);
            string path = $"accounts/{userLower}/ControllerProfiles/{platformKey}/{titleKeySafe}/profiles.json";

            try
            {
                var (profiles, _) = await ReadFileAsync<List<Models.ControllerProfile>>(path, ct);
                return profiles ?? new List<Models.ControllerProfile>();
            }
            catch
            {
                return new List<Models.ControllerProfile>();
            }
        }

        // ── GitHub API response models ─────────────────────────────────────────
        private sealed class GitHubFileResponse
        {
            [JsonPropertyName("content")] public string Content { get; set; } = "";
            [JsonPropertyName("sha")]     public string Sha     { get; set; } = "";
        }

        private sealed class GitHubWriteBody
        {
            [JsonPropertyName("message")]   public string          Message   { get; set; } = "";
            [JsonPropertyName("content")]   public string          Content   { get; set; } = "";
            [JsonPropertyName("sha")]       public string?         Sha       { get; set; }
            [JsonPropertyName("committer")] public GitHubCommitter Committer { get; set; } = new();
        }

        private sealed class GitHubCommitter
        {
            [JsonPropertyName("name")]  public string Name  { get; set; } = "";
            [JsonPropertyName("email")] public string Email { get; set; } = "";
        }
    }
}
