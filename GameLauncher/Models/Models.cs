using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Linq;
using System.Net;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace GameLauncher.Models
{
    /// <summary>Row that can be highlighted by controller navigation.</summary>
    public class SelectableItem : INotifyPropertyChanged
    {
        private bool _isSelected;
        public event PropertyChangedEventHandler? PropertyChanged;
        public bool IsSelected
        {
            get => _isSelected;
            set { if (_isSelected != value) { _isSelected = value; PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IsSelected))); } }
        }
    }

    public class UserProfile
    {
        [JsonPropertyName("username")]            public string  Username     { get; set; } = "";
        [JsonPropertyName("email")]               public string  Email        { get; set; } = "";
        [JsonPropertyName("password_hash")]       public string  PasswordHash { get; set; } = "";
        [JsonPropertyName("created_at")]          public string  CreatedAt    { get; set; } = "";
        [JsonPropertyName("api_token_issued_at")] public string? TokenIssuedAt{ get; set; }
        /// <summary>Cloud-synced GamerScore total, updated after each play session.</summary>
        [JsonPropertyName("gamerScore")]          public int?    GamerScore   { get; set; }
        /// <summary>Steam 64-bit User ID, synced to the cloud so Device B can read it.</summary>
        [JsonPropertyName("steamUserId")]         public string? SteamUserId  { get; set; }
        /// <summary>Total owned game count (cloud + local + repacks + roms), synced to cloud.</summary>
        [JsonPropertyName("totalGames")]          public int?    TotalGames   { get; set; }
    }

    public class Game
    {
        [JsonPropertyName("platform")]           public string        Platform           { get; set; } = "";
        [JsonPropertyName("title")]              public string        Title              { get; set; } = "";
        [JsonPropertyName("titleId")]            public string?       TitleId            { get; set; }
        [JsonPropertyName("coverUrl")]           public string?       CoverUrl           { get; set; }
        [JsonPropertyName("screenshots")]        public List<string>? Screenshots        { get; set; }
        [JsonPropertyName("addedAt")]            public string        AddedAt            { get; set; } = "";
        [JsonPropertyName("lastPlayedAt")]       public string?       LastPlayedAt       { get; set; }
        [JsonPropertyName("playtimeMinutes")]    public int           PlaytimeMinutes    { get; set; }
        [JsonPropertyName("genre")]              public string?       Genre              { get; set; }
        [JsonPropertyName("description")]        public string?       Description        { get; set; }
        [JsonPropertyName("rating")]             public double?       Rating             { get; set; }
        [JsonPropertyName("price")]              public string?       Price              { get; set; }
        [JsonPropertyName("mods")]               public List<ModLink>? Mods              { get; set; }
        [JsonPropertyName("sysSpecMin")]         public SystemSpec?   SysSpecMin         { get; set; }
        [JsonPropertyName("sysSpecRecommended")] public SystemSpec?   SysSpecRecommended { get; set; }
        [JsonPropertyName("achievementsUrl")]    public string?       AchievementsUrl    { get; set; }
        /// <summary>Per-user licence for Game OS exclusives, issued when the game is claimed (launcher or web).</summary>
        [JsonPropertyName("licenseKey")]         public string?       LicenseKey         { get; set; }
        [JsonPropertyName("trailerUrl")]         public string?       TrailerUrl         { get; set; }
        [JsonPropertyName("exophaseUrl")]        public string?       ExophaseUrl        { get; set; }
        /// <summary>Steam App ID for games sourced from the Steam API (0 or null = not a Steam game).</summary>
        [JsonPropertyName("steamAppId")]         public long?         SteamAppId         { get; set; }
        // UI-only (not persisted) – enriched from demo data
        [JsonIgnore] public string?  CoverColor    { get; set; }
        [JsonIgnore] public string?  CoverGradient { get; set; }
        // UI-only – per-game achievements loaded from AchievementsUrl / passed at login
        [JsonIgnore] public List<Achievement>? GameAchievements { get; set; }
        /// <summary>
        /// Total number of achievements defined for this game (from the database/cache).
        /// Populated once the full achievement template is loaded.  0 means unknown.
        /// </summary>
        [JsonIgnore] public int TotalAchievements { get; set; }
        [JsonIgnore] public string   RatingStars   =>
            Rating.HasValue ? new string('★', (int)System.Math.Round(Rating.Value / 2.0))
                              + new string('☆', 5 - (int)System.Math.Round(Rating.Value / 2.0)) : "—";
        /// <summary>Human-readable playtime string, e.g. "3h 20m" or "45m".</summary>
        [JsonIgnore] public string PlaytimeLabel =>
            PlaytimeMinutes >= 60
                ? $"{PlaytimeMinutes / 60}h {PlaytimeMinutes % 60}m"
                : PlaytimeMinutes > 0 ? $"{PlaytimeMinutes}m" : "";
        /// <summary>
        /// Achievement count label shown on library cards (e.g. "🏆 12 / 50").
        /// Uses <see cref="TotalAchievements"/> as the denominator when it is known
        /// (non-zero); otherwise falls back to <see cref="GameAchievements"/>.Count
        /// so the label is still shown while the full template is being loaded.
        /// Returns empty string when no achievements are loaded.
        /// </summary>
        [JsonIgnore] public string AchievementCountLabel
        {
            get
            {
                if (GameAchievements == null || GameAchievements.Count == 0) return "";
                int unlocked = 0;
                foreach (var a in GameAchievements)
                    if (a.IsUnlocked) unlocked++;
                int total = TotalAchievements > 0 ? TotalAchievements : GameAchievements.Count;
                return $"🏆 {unlocked} / {total}";
            }
        }
    }

    public class ModLink
    {
        [JsonPropertyName("name")] public string Name { get; set; } = "";
        [JsonPropertyName("url")]  public string Url  { get; set; } = "";
        [JsonPropertyName("genres")] public List<string>? Genres { get; set; }
    }

    // ── Ryujinx mod management (Nintendo Switch) ──────────────────────────────

    /// <summary>
    /// A single mod entry from a Ryujinx <c>mods.json</c> file.
    /// Located at <c>{RyujinxPortableDir}\games\{titleId}\mods.json</c>.
    /// </summary>
    public class RyujinxMod
    {
        [JsonPropertyName("name")]    public string Name    { get; set; } = "";
        [JsonPropertyName("path")]    public string Path    { get; set; } = "";
        [JsonPropertyName("enabled")] public bool   Enabled { get; set; }
    }

    /// <summary>Root wrapper for <c>mods.json</c>: <c>{ "mods": [ … ] }</c>.</summary>
    public class RyujinxModConfig
    {
        [JsonPropertyName("mods")] public List<RyujinxMod> Mods { get; set; } = new();
    }

    public class SystemSpec
    {
        [JsonPropertyName("cpu")]    public string? Cpu    { get; set; }
        [JsonPropertyName("gpu")]    public string? Gpu    { get; set; }
        [JsonPropertyName("ram")]    public string? Ram    { get; set; }
        [JsonPropertyName("os")]     public string? Os     { get; set; }
        [JsonPropertyName("storage")]public string? Storage{ get; set; }
    }

    public class Achievement : INotifyPropertyChanged
    {
        public event PropertyChangedEventHandler? PropertyChanged;
        private bool _isCardFocused;
        /// <summary>Controller focus highlight on the Wii/Switch game card shelf.</summary>
        [JsonIgnore] public bool IsCardFocused
        {
            get => _isCardFocused;
            set { if (_isCardFocused != value) { _isCardFocused = value; PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IsCardFocused))); } }
        }

        [JsonPropertyName("platform")]      public string  Platform      { get; set; } = "";
        [JsonPropertyName("gameTitle")]     public string  GameTitle     { get; set; } = "";
        [JsonPropertyName("achievementId")] public string  AchievementId { get; set; } = "";
        [JsonPropertyName("name")]          public string  Name          { get; set; } = "";
        [JsonPropertyName("description")]   public string  Description   { get; set; } = "";
        [JsonPropertyName("unlockedAt")]    public string  UnlockedAt    { get; set; } = "";
        /// <summary>Achievement icon image URL from the real Games.Database.</summary>
        [JsonIgnore] public string? IconUrl      { get; set; }
        /// <summary>True when the achievement has been unlocked (UnlockedAt is non-empty and not the Unix epoch sentinel).</summary>
        [JsonIgnore] public bool    IsUnlocked   => !string.IsNullOrEmpty(UnlockedAt) &&
                                                    !UnlockedAt.StartsWith("1970-01-01T00:00:00", StringComparison.OrdinalIgnoreCase);
        /// <summary>Opacity used in the UI: 1.0 for unlocked, 0.35 for locked (darkened).</summary>
        [JsonIgnore] public double  LockedOpacity => IsUnlocked ? 1.0 : 0.35;
        /// <summary>"🏆" when unlocked, "🔒" when locked — mirrors the website's achievement cards.</summary>
        [JsonIgnore] public string  StatusIcon    => IsUnlocked ? "🏆" : "🔒";
        /// <summary>"🏆 Unlocked {date}" or "🔒 Locked" status line for achievement cards.</summary>
        [JsonIgnore] public string  StatusLabel   => IsUnlocked
            ? (DateTimeOffset.TryParse(UnlockedAt, out var dt)
                ? $"🏆 Unlocked {dt.LocalDateTime:MMM d, yyyy}"
                : "🏆 Unlocked")
            : "🔒 Locked";
    }

    public class FriendRequest
    {
        [JsonPropertyName("from")]   public string From   { get; set; } = "";
        [JsonPropertyName("sentAt")] public string SentAt { get; set; } = "";
    }

    public class Message
    {
        [JsonPropertyName("from")]   public string From   { get; set; } = "";
        [JsonPropertyName("text")]   public string Text   { get; set; } = "";
        [JsonPropertyName("sentAt")] public string SentAt { get; set; } = "";
    }

    public class GameInvite : SelectableItem
    {
        [JsonPropertyName("inviteId")]    public string  InviteId    { get; set; } = "";
        [JsonPropertyName("from")]        public string  From        { get; set; } = "";
        [JsonPropertyName("gameName")]    public string  GameName    { get; set; } = "";
        [JsonPropertyName("platform")]    public string  Platform    { get; set; } = "";
        [JsonPropertyName("connectionType")] public string ConnectionType { get; set; } = "";
        [JsonPropertyName("sentAt")]      public string  SentAt      { get; set; } = "";
        [JsonPropertyName("status")]      public string  Status      { get; set; } = "";
        [JsonPropertyName("respondedAt")] public string? RespondedAt { get; set; }

        // Watch-party invites ("kind":"watch") carry the hosted relay room instead of a game connection.
        [JsonPropertyName("kind")]      public string? Kind      { get; set; }
        [JsonPropertyName("game")]      public string? Game      { get; set; }
        [JsonPropertyName("roomId")]    public string? RoomId    { get; set; }
        [JsonPropertyName("relayUrl")]  public string? RelayUrl  { get; set; }
        [JsonPropertyName("mediaType")] public string? MediaType { get; set; }
        [JsonPropertyName("season")]    public string? Season    { get; set; }
        [JsonPropertyName("episode")]   public string? Episode   { get; set; }
        // Direct watch parties: the viewer opens http://{room address}:{StreamPort}/?pin={StreamPin} over the shared virtual LAN.
        [JsonPropertyName("streamPort")] public int?    StreamPort { get; set; }
        [JsonPropertyName("streamPin")]  public string? StreamPin  { get; set; }
        /// <summary>Play-together invite: the guest sees the host's screen and controls it with their own controller.</summary>
        [JsonPropertyName("control")]    public bool    Control    { get; set; }
        // Peer-to-peer virtual LAN rooms (no backend): the invite carries everything the guest needs to connect.
        [JsonPropertyName("lanSubnet")] public int?    LanSubnet { get; set; }
        [JsonPropertyName("lanVip")]    public int?    LanVip    { get; set; }
        [JsonPropertyName("lanHostEp")] public string? LanHostEp { get; set; }
        /// <summary>Set locally while accepting a peer-to-peer invite; sent back to the host in the accept response.</summary>
        [JsonIgnore] public string? AcceptEndpoint { get; set; }
        [JsonIgnore] public bool IsP2pLan => LanSubnet != null && LanVip != null && !string.IsNullOrWhiteSpace(LanHostEp);
        [JsonIgnore] public bool IsWatchParty => string.Equals(Kind, "watch", StringComparison.OrdinalIgnoreCase);
        [JsonIgnore] public bool IsOnlineGameInvite => !string.IsNullOrWhiteSpace(Game) && !string.IsNullOrWhiteSpace(RoomId);
        [JsonIgnore] public string Glyph => IsWatchParty ? (Control ? "🎮" : "📺") : "🎮";
        [JsonIgnore] public string AcceptLabel => IsWatchParty ? "Join" : "Accept";
        /// <summary>Safe text for the Inbox tile; never contains the host's address.</summary>
        [JsonIgnore] public string Summary => IsWatchParty
            ? (Control ? $"{From} invited you to play together" : $"{From} invited you to a watch party")
            : $"{From} invited you" + (string.IsNullOrWhiteSpace(Platform) ? "" : " · " + Platform)
              + (string.IsNullOrWhiteSpace(ConnectionType) ? "" : " · " + ConnectionType);
    }

    /// <summary>A public LFG / group room published to the shared swarm. The connection endpoint is never included.</summary>
    public class LfgRoom
    {
        [JsonPropertyName("roomId")]     public string       RoomId     { get; set; } = "";
        [JsonPropertyName("host")]       public string       Host       { get; set; } = "";
        [JsonPropertyName("game")]       public string       Game       { get; set; } = "";
        [JsonPropertyName("platform")]   public string       Platform   { get; set; } = "";
        [JsonPropertyName("kind")]       public string       Kind       { get; set; } = "lfg";
        [JsonPropertyName("maxPlayers")] public int          MaxPlayers { get; set; }
        [JsonPropertyName("members")]    public List<string> Members    { get; set; } = new();
        public string KindLabel   => Kind == "group" ? "Group" : "LFG";
        public string PlayersText => $"{Members.Count}/{MaxPlayers}";
        public bool   CanJoin     => Members.Count < MaxPlayers;
    }

    public class ActivityEntry
    {
        /// <summary>Event type: "playtime" (default) or "achievement_unlocked".</summary>
        [JsonPropertyName("type")]            public string? Type            { get; set; }
        [JsonPropertyName("platform")]        public string  Platform        { get; set; } = "";
        [JsonPropertyName("gameTitle")]       public string  GameTitle       { get; set; } = "";
        [JsonPropertyName("titleId")]         public string? TitleId         { get; set; }
        [JsonPropertyName("sessionStart")]    public string  SessionStart    { get; set; } = "";
        [JsonPropertyName("sessionEnd")]      public string? SessionEnd      { get; set; }
        [JsonPropertyName("minutesPlayed")]   public int     MinutesPlayed   { get; set; }
        [JsonPropertyName("loggedAt")]        public string  LoggedAt        { get; set; } = "";
        /// <summary>For achievement_unlocked events: the achievement name.</summary>
        [JsonPropertyName("achievementName")] public string? AchievementName { get; set; }
        /// <summary>For achievement_unlocked events: optional icon URL or local path.</summary>
        [JsonPropertyName("achievementIcon")] public string? AchievementIcon { get; set; }
    }

    /// <summary>Public "I'm live" marker stored in accounts/{user}/broadcast.json. Holds only the hosted relay address — never the user's IP.</summary>
    public class BroadcastInfo
    {
        [JsonPropertyName("live")]     public bool Live { get; set; }
        [JsonPropertyName("relayUrl")] public string? RelayUrl { get; set; }
        [JsonPropertyName("roomId")]   public string? RoomId { get; set; }
        [JsonPropertyName("title")]    public string? Title { get; set; }
        [JsonPropertyName("startedAt")] public string? StartedAt { get; set; }
    }

    public class PresenceData
    {
        [JsonPropertyName("username")]    public string? Username    { get; set; }
        [JsonPropertyName("lastSeen")]    public string? LastSeen    { get; set; }
        /// <summary>Title of the game the user is currently playing, or null when idle.</summary>
        [JsonPropertyName("currentGame")] public string? CurrentGame { get; set; }
    }

    /// <summary>
    /// Lightweight cross-device sync signal written to the cloud whenever a play
    /// session ends.  Other open instances poll this tiny file every 30 seconds;
    /// when <see cref="LastActivityAt"/> advances they immediately re-fetch playtime
    /// and recently-played data without waiting for the 5-minute full sync tick.
    /// </summary>
    public class SyncSignal
    {
        /// <summary>ISO 8601 UTC timestamp of the most-recently completed play session.</summary>
        [JsonPropertyName("lastActivityAt")] public string? LastActivityAt { get; set; }
    }

    /// <summary>
    /// A network address entry stored locally for a friend
    /// (e.g. their Radmin VPN IP or LAN address for direct-connect multiplayer).
    /// These are never sent to the backend — they live only in local storage.
    /// </summary>
    public class FriendIpEntry
    {
        [System.Text.Json.Serialization.JsonPropertyName("label")]
        public string Label   { get; set; } = "";
        [System.Text.Json.Serialization.JsonPropertyName("address")]
        public string Address { get; set; } = "";
        /// <summary>"radmin", "local", "zerotier", or "hamachi".</summary>
        [System.Text.Json.Serialization.JsonPropertyName("type")]
        public string Type    { get; set; } = "local";
        public string TypeLabel => Type?.ToLowerInvariant() switch
        {
            "radmin"   => "Radmin",
            "zerotier" => "ZeroTier",
            "hamachi"  => "Hamachi",
            _          => "Local",
        };
    }

    /// <summary>A friend displayed in the Friends screen, populated from presence API.</summary>
    public class FriendEntry : SelectableItem
    {
        public string Username      { get; set; } = "";
        /// <summary>First character of Username, upper-cased, for the avatar circle.</summary>
        public string AvatarInitial =>
            Username.Length > 0 ? Username[0].ToString().ToUpper() : "?";
        /// <summary>Online / Away / Offline, derived from lastSeen timestamp.</summary>
        public string Status        { get; set; } = "Offline";
        public string LastSeen      { get; set; } = "Unknown";
        public bool   IsOnline      => Status == "Online";
        public bool   IsAway        => Status == "Away";
        /// <summary>Game the friend is currently playing (shown on their card when Online/Away).</summary>
        public string? CurrentGame      { get; set; }
        /// <summary>Title of the most recently played game (shown on offline friend cards).</summary>
        public string? RecentGameTitle  { get; set; }
        /// <summary>Platform of the most recently played game (e.g. "PC", "Switch").</summary>
        public string? RecentGamePlatform { get; set; }
        /// <summary>Friend's GamerScore total (fetched from their cloud profile).</summary>
        public int     GamerScore    { get; set; }
        /// <summary>Human-readable GamerScore label, e.g. "1,250 GS". Empty when GamerScore is 0.</summary>
        public string  GamerScoreLabel =>
            GamerScore > 0 ? $"{GamerScore:N0} GS" : "";
        /// <summary>
        /// Locally-stored network addresses for this friend (Radmin IP, LAN IP, etc.).
        /// Populated by <c>FriendIpService</c> after the friend list is loaded; never synced to
        /// the cloud backend.
        /// </summary>
        public System.Collections.ObjectModel.ObservableCollection<FriendIpEntry> IpAddresses { get; }
            = new();
        public bool HasIpAddresses => IpAddresses.Count > 0;
    }

    /// <summary>An item in the Friends Recent Activity feed (what friends have been playing).</summary>
    public class FriendActivityItem
    {
        public string Username     { get; set; } = "";
        /// <summary>First character of Username for the avatar circle.</summary>
        public string AvatarInitial =>
            Username.Length > 0 ? Username[0].ToString().ToUpper() : "?";
        /// <summary>Game title associated with this activity event.</summary>
        public string GameTitle    { get; set; } = "";
        /// <summary>Platform tag, e.g. "PC", "Switch", "Xbox 360".</summary>
        public string Platform     { get; set; } = "";
        /// <summary>Human-readable time ago, e.g. "2 hours ago".</summary>
        public string TimeAgo      { get; set; } = "";
        /// <summary>Short description shown in the activity row, e.g. "played for 45m".</summary>
        public string ActivityText { get; set; } = "";
        /// <summary>"🎮" for play sessions, "🏆" for achievement unlocks.</summary>
        public string Icon         { get; set; } = "🎮";
        /// <summary>
        /// Numeric key used to sort activity items chronologically.
        /// Lower values appear first.  Set to 0 for "just now" / currently playing,
        /// increasing for older activity.
        /// </summary>
        public int SortKey         { get; set; }
    }

    /// <summary>An incoming friend request shown in the Friends screen.</summary>
    public class FriendRequestDisplay : SelectableItem
    {
        public string FromUsername  { get; set; } = "";
        public string AvatarInitial =>
            FromUsername.Length > 0 ? FromUsername[0].ToString().ToUpper() : "?";
        public string SentAgo       { get; set; } = "";
    }

    /// <summary>Session data saved locally so players can stay logged in.</summary>
    public class SavedSession
    {
        public string Username    { get; set; } = "";
        public string DisplayName { get; set; } = "";
        public string AvatarColor { get; set; } = "#1e90ff";
        public string SavedAt     { get; set; } = "";
    }

    /// <summary>A locally installed game detected by scanning drives.</summary>
    public class LocalGame
    {
        public string Title          { get; set; } = "";
        public string ExecutablePath { get; set; } = "";
        public string DriveRoot      { get; set; } = "";
        public string FolderPath     { get; set; } = "";
        public string ExecutableType { get; set; } = ""; // "exe", "app", "elf"
        /// <summary>Which storefront or scanner discovered this game (e.g. "Steam", "Epic", "GOG", "Xbox", "Local").</summary>
        public string Source         { get; set; } = "Local";
        /// <summary>Steam AppId when Source == "Steam", 0 otherwise.  Used to launch via steam://launch/{AppId}.</summary>
        public int SteamAppId        { get; set; }
        /// <summary>All drive locations where this game was found (populated when same title exists on multiple drives).</summary>
        public List<LocalGameDriveEntry> DriveInstances { get; set; } = new();
        [JsonIgnore] public bool HasMultipleDrives => DriveInstances.Count > 1;
        [JsonIgnore] public string DriveCountLabel => $"{DriveInstances.Count} drives";
    }

    /// <summary>A repack archive found in a Repacks directory, ready to install.</summary>
    public class LocalRepack
    {
        public string Title    { get; set; } = "";
        public string FilePath { get; set; } = "";
        public string FileType { get; set; } = ""; // "zip", "rar", "folder"
        public long   SizeBytes{ get; set; }
        /// <summary>True when the repack folder contains an "Update" sub-directory (patch/update to apply after installation).</summary>
        public bool   HasUpdate  { get; set; }
        /// <summary>Path to the Update sub-directory inside the repack folder, if present.</summary>
        public string? UpdatePath { get; set; }
        /// <summary>True when a matching game is also found in the Games folder (i.e. this title is already installed).</summary>
        public bool   IsInstalledGame { get; set; }

        private string? _sizeLabel;
        public string SizeLabel =>
            _sizeLabel ??=
                SizeBytes >= 1_073_741_824 ? $"{SizeBytes / 1_073_741_824.0:F1} GB" :
                SizeBytes >= 1_048_576     ? $"{SizeBytes / 1_048_576.0:F0} MB"     :
                SizeBytes >= 1_024         ? $"{SizeBytes / 1_024.0:F0} KB"         :
                $"{SizeBytes} B";
    }

    /// <summary>A store entry shown in the Games Store screen.</summary>
    /// <summary>An entry in the shared "New" games feed (store/new-games.json).</summary>
    public class NewGameEntry
    {
        [JsonPropertyName("platform")]   public string  Platform   { get; set; } = "";
        [JsonPropertyName("title")]      public string  Title      { get; set; } = "";
        [JsonPropertyName("titleId")]    public string? TitleId    { get; set; }
        [JsonPropertyName("coverUrl")]   public string? CoverUrl   { get; set; }
        [JsonPropertyName("steamAppId")] public long?   SteamAppId { get; set; }
        [JsonPropertyName("source")]     public string  Source     { get; set; } = "";
        [JsonPropertyName("addedAt")]    public string  AddedAt    { get; set; } = "";
    }

    /// <summary>Store card that can be highlighted by controller/keyboard navigation.</summary>
    public interface IStoreFocusable
    {
        bool IsFocused { get; set; }
    }

    public class StoreGame : System.ComponentModel.INotifyPropertyChanged, IStoreFocusable
    {
        public event System.ComponentModel.PropertyChangedEventHandler? PropertyChanged;
        private bool _isFocused;
        public bool IsFocused
        {
            get => _isFocused;
            set
            {
                if (_isFocused == value) return;
                _isFocused = value;
                PropertyChanged?.Invoke(this, new System.ComponentModel.PropertyChangedEventArgs(nameof(IsFocused)));
            }
        }

        public string        Title           { get; set; } = "";
        public string        Platform        { get; set; } = "";
        public string        Genre           { get; set; } = "";
        public string        Price           { get; set; } = "";
        public double        Rating          { get; set; }
        public string        Description     { get; set; } = "";
        public bool          IsFeatured      { get; set; }
        public string        ReleaseYear     { get; set; } = "";
        public string        CoverColor      { get; set; } = "#1e1b4b";
        public string        CoverGradient   { get; set; } = "#1e1b4b,#312e81";
        public string?       CoverUrl        { get; set; }
        public List<string>? Screenshots     { get; set; }
        /// <summary>YouTube trailer URL from the real Games.Database.</summary>
        public string?       TrailerUrl      { get; set; }
        /// <summary>Link to the achievements JSON file in the Games.Database.</summary>
        public string?       AchievementsUrl { get; set; }
        /// <summary>Direct store page URL (e.g. Steam store page, Nintendo eShop).</summary>
        public string?       StorePageUrl    { get; set; }
        /// <summary>Store categories from the Games.Database (e.g. Exclusive, Coming Soon, Updated).</summary>
        public List<string>? Categories      { get; set; }
        /// <summary>Last-modified time from the Games.Database, when present.</summary>
        public System.DateTime? UpdatedAt    { get; set; }
        public bool HasCategory(string c) => Categories != null && Categories.Any(x => string.Equals(x, c, System.StringComparison.OrdinalIgnoreCase));
        private string? _compatBorder;
        /// <summary>Card border colour from community compat votes: green / amber / red (transparent when no votes).</summary>
        public string CompatBorderBrush => _compatBorder ??= GameLauncher.Services.GameReviewService.GetCompatVerdictColor(Platform, Title);
        public double CompatBorderThickness => CompatBorderBrush == "Transparent" ? 0 : 3;
        public string        RatingStars     =>
            new string('★', (int)System.Math.Round(Rating / 2.0))
            + new string('☆', 5 - (int)System.Math.Round(Rating / 2.0));
    }

    /// <summary>One drive location where a LocalGame was found.</summary>
    public class LocalGameDriveEntry
    {
        public string DriveRoot      { get; set; } = "";
        public string FolderPath     { get; set; } = "";
        public string ExecutablePath { get; set; } = "";
        public string ExecutableType { get; set; } = "";
    }

    /// <summary>A locally found ROM file for a non-PC platform.</summary>
    public class LocalRom
    {
        public string Title        { get; set; } = "";
        public string Platform     { get; set; } = "";
        public string FilePath     { get; set; } = "";
        public string FileType     { get; set; } = ""; // e.g. "iso", "gb", "snes"
        public long   SizeBytes    { get; set; }
        /// <summary>Platform-specific title ID (e.g. PS3: BLUS30305, Switch: 0100ADC022586000) extracted from the folder/file name when it matches a known TitleID pattern.</summary>
        public string? TitleId     { get; set; }
        /// <summary>Region/language tags extracted from the ROM filename, e.g. ["Europe", "USA"].</summary>
        public List<string> Regions         { get; set; } = new();
        /// <summary>Additional file paths when multiple ROM files share the same base title (e.g. multi-disk or multi-region).</summary>
        public List<string> AdditionalPaths { get; set; } = new();

        private string? _sizeLabel;
        public string SizeLabel =>
            _sizeLabel ??=
                SizeBytes >= 1_073_741_824 ? $"{SizeBytes / 1_073_741_824.0:F1} GB" :
                SizeBytes >= 1_048_576     ? $"{SizeBytes / 1_048_576.0:F0} MB"     :
                SizeBytes >= 1_024         ? $"{SizeBytes / 1_024.0:F0} KB"         :
                $"{SizeBytes} B";
    }

    /// <summary>
    /// A drive that has (or can have) a Games folder, shown in the
    /// install-drive picker when extracting a zip/rar repack.
    /// </summary>
    public class InstallDriveOption
    {
        /// <summary>Drive root path (e.g. "C:\", "/dev/sdb1").</summary>
        public string DriveRoot     { get; set; } = "";
        /// <summary>Full path to the Games folder on this drive.</summary>
        public string GamesFolderPath { get; set; } = "";
        /// <summary>Human-readable free-space label (e.g. "120 GB free").</summary>
        public string FreeSpaceLabel{ get; set; } = "";
        /// <summary>Whether the Games folder already exists on this drive.</summary>
        public bool   GamesExists   { get; set; }
    }

    // ── Per-dashboard customisation ───────────────────────────────────────────

    /// <summary>
    /// User customisation of one dashboard design (Settings → Design → ⚙ next to Dashboard):
    /// which assets are shown, accent colour, size and position. Stored per design name.
    /// </summary>
    public class DashboardOptions
    {
        /// <summary>Asset key → visible. Missing keys use the design's default (visible).</summary>
        [JsonPropertyName("assets")]  public Dictionary<string, bool> Assets { get; set; } = new();
        /// <summary>Accent colour as #RRGGBB; empty = the design's own colour.</summary>
        [JsonPropertyName("accent")]  public string AccentColor { get; set; } = "";
        /// <summary>Content scale (0.6 – 1.4).</summary>
        [JsonPropertyName("scale")]   public double Scale   { get; set; } = 1.0;
        /// <summary>Design variant, e.g. XB360 "OG" or "Kinetic"; empty = the design's first version.</summary>
        [JsonPropertyName("version")] public string Version { get; set; } = "";
        /// <summary>Horizontal content offset in pixels.</summary>
        [JsonPropertyName("offsetX")] public double OffsetX { get; set; }
        /// <summary>Vertical content offset in pixels.</summary>
        [JsonPropertyName("offsetY")] public double OffsetY { get; set; }
    }

    // ── Application-wide settings ─────────────────────────────────────────────

    /// <summary>
    /// Application-wide preferences persisted by <see cref="GameLauncher.Services.AppSettingsService"/>.
    /// </summary>
    public class AppSettings
    {
        /// <summary>
        /// When <see langword="true"/> (the default), the launcher checks whether the
        /// Games.Database platform JSON files are stale on every startup and downloads
        /// fresh data as needed.  Set to <see langword="false"/> to skip the network
        /// check and always use the locally cached database.
        /// </summary>
        [JsonPropertyName("autoUpdate")]    public bool AutoUpdate    { get; set; } = true;

        /// <summary>
        /// When <see langword="true"/>, the launcher checks GitHub Releases for a new
        /// version of Game.OS after a successful login and then every 12 hours while
        /// online, downloading the release asset to the same directory as the executable,
        /// ready for the user to apply the update by restarting.  Set to
        /// <see langword="false"/> to skip the automatic update check.
        /// </summary>
        [JsonPropertyName("appAutoUpdate")] public bool AppAutoUpdate { get; set; } = true;

        /// <summary>
        /// When <see langword="true"/>, Game.OS checks for and applies an update when
        /// the application exits (before closing).
        /// </summary>
        [JsonPropertyName("updateOnExit")] public bool UpdateOnExit { get; set; } = false;

        /// <summary>
        /// When <see langword="true"/>, Game.OS checks for and applies an update when
        /// the application starts (at login time).
        /// </summary>
        [JsonPropertyName("updateOnStart")] public bool UpdateOnStart { get; set; } = false;

        /// <summary>
        /// When <see langword="true"/>, the launcher shows a prompt ("Update available —
        /// Update now / Update later") before applying any automatic update.
        /// When <see langword="false"/> and <see cref="AppAutoUpdate"/> is enabled,
        /// updates are applied silently based on <see cref="UpdateOnStart"/> /
        /// <see cref="UpdateOnExit"/> settings.
        /// </summary>
        [JsonPropertyName("acceptAutoUpdate")] public bool AcceptAutoUpdate { get; set; } = true;

        /// <summary>Maximum capture rate for the local PC stream.</summary>
        [JsonPropertyName("streamFrameRate")] public int StreamFrameRate { get; set; } = 20;
        /// <summary>Base URL of the hosted stream relay used by Start Broadcasting / Watch Party (see /stream-relay).</summary>
        [JsonPropertyName("streamRelayUrl")] public string StreamRelayUrl { get; set; } = "";
        /// <summary>Hosted Game OS web app address; watch-party invites open its watch.html viewer.</summary>
        [JsonPropertyName("webAppUrl")] public string WebAppUrl { get; set; } = "https://koriebonx98.github.io/Game.OS.Userdata/";
        [JsonPropertyName("streamRelayKey")] public string StreamRelayKey { get; set; } = "";
        /// <summary>Maximum output width for the local PC stream.</summary>
        [JsonPropertyName("streamMaxWidth")] public int StreamMaxWidth { get; set; } = 1280;
        /// <summary>JPEG quality from 30 (lower bandwidth) to 90 (higher quality).</summary>
        [JsonPropertyName("streamJpegQuality")] public int StreamJpegQuality { get; set; } = 60;
        /// <summary>Whether desktop loopback audio is available to stream clients.</summary>
        [JsonPropertyName("streamAudioEnabled")] public bool StreamAudioEnabled { get; set; } = true;

        /// <summary>
        /// When <see langword="true"/> (the default), the launcher plays the Game.OS
        /// intro animation on startup.  Set to <see langword="false"/> to skip it.
        /// </summary>
        [JsonPropertyName("showIntroVideo")] public bool ShowIntroVideo { get; set; } = true;

        /// <summary>Library page shelves and badges (Settings → Design → Library ⚙).</summary>
        [JsonPropertyName("libShowRecentlyAdded")]  public bool LibraryShowRecentlyAdded  { get; set; } = true;
        [JsonPropertyName("libShowRecentlyPlayed")] public bool LibraryShowRecentlyPlayed { get; set; } = true;
        [JsonPropertyName("libShowRecommended")]    public bool LibraryShowRecommended    { get; set; } = true;
        [JsonPropertyName("libShowNotPlayedBadge")] public bool LibraryShowNotPlayedBadge { get; set; } = true;
        [JsonPropertyName("libShowMultiStoreBadge")] public bool LibraryShowMultiStoreBadge { get; set; } = true;
        [JsonPropertyName("libShowPlatformIcons")]  public bool LibraryShowPlatformIcons  { get; set; } = true;

        /// <summary>
        /// Optional path to a custom intro video file.  When non-empty and
        /// <see cref="ShowIntroVideo"/> is <see langword="true"/>, this file is used
        /// instead of the built-in intro animation.
        /// </summary>
        /// <summary>Folders/drives that game saves are backed up to (all are written; restore uses the first holding saves).</summary>
        [JsonPropertyName("gameSavesLocations")] public List<string> GameSavesLocations { get; set; } = new();

        /// <summary>Root folder for captured screenshots/recordings ("Media/Games/{Platform}/{Game}"). Blank = Data/Media.</summary>
        [JsonPropertyName("mediaLocation")] public string MediaLocation { get; set; } = "";

        [JsonPropertyName("introVideoPath")] public string IntroVideoPath { get; set; } = "";

        /// <summary>
        /// True once the player has completed the initial device setup flow and reviewed
        /// the launcher's local preferences at least once.
        /// </summary>
        [JsonPropertyName("hasAcceptedDisclosure")] public bool HasAcceptedDisclosure { get; set; } = false;
        [JsonPropertyName("hasCompletedFirstRunSetup")] public bool HasCompletedFirstRunSetup { get; set; } = false;

        /// <summary>
        /// Selected launcher design theme. Supported values: <c>Default</c>, <c>XB360</c>, and <c>PS5</c>.
        /// </summary>
        [JsonPropertyName("designTheme")] public string DesignTheme { get; set; } = "Default";

        /// <summary>Per-dashboard customisation keyed by design name ("Default", "Wii", "Switch", …).</summary>
        [JsonPropertyName("dashboardOptions")]
        public Dictionary<string, DashboardOptions> DashboardOptions { get; set; } = new(StringComparer.OrdinalIgnoreCase);

        /// <summary>Layout of the Games (library) page: "Default" or "PS5".</summary>
        [JsonPropertyName("gamesTheme")] public string GamesTheme { get; set; } = "Default";

        /// <summary>Navigation sound pack folder name ("Off" disables sounds).</summary>
        [JsonPropertyName("soundTheme")] public string SoundTheme { get; set; } = "Default";

        /// <summary>Settings page layout: Default or Xbox One.</summary>
        [JsonPropertyName("settingsTheme")] public string SettingsTheme { get; set; } = "Default";

        /// <summary>Movies &amp; TV page design: "Default" or "Cinema" (older "Netflix" values are still read).</summary>
        [JsonPropertyName("moviesTvTheme")] public string MoviesTvTheme { get; set; } = "Default";

        /// <summary>Music page design: "Default" or "Spotify".</summary>
        [JsonPropertyName("musicTheme")] public string MusicTheme { get; set; } = "Default";

        /// <summary>Settings → Media: seconds skipped by the skip buttons / D-pad.</summary>
        [JsonPropertyName("mediaSkipSeconds")] public int MediaSkipSeconds { get; set; } = 10;
        [JsonPropertyName("showMovieDetails")] public bool ShowMovieDetails { get; set; } = true;
        [JsonPropertyName("showTvDetails")] public bool ShowTvDetails { get; set; } = true;
        [JsonPropertyName("autoPlayNextEpisode")] public bool AutoPlayNextEpisode { get; set; } = true;
        [JsonPropertyName("musicShuffle")] public bool MusicShuffle { get; set; }
        [JsonPropertyName("musicRepeat")] public bool MusicRepeat { get; set; } = true;
        [JsonPropertyName("onlineMediaInfo")] public bool OnlineMediaInfo { get; set; } = true;
        /// <summary>Preferred online info source: "Auto", "TMDB", "OMDb", "TVmaze", "Cinemeta", "iTunes", "Deezer" or "MusicBrainz".</summary>
        [JsonPropertyName("mediaInfoSource")] public string MediaInfoSource { get; set; } = "Auto";
        /// <summary>Per-type info source ("Auto" = built-in order). Empty = fall back to the legacy <see cref="MediaInfoSource"/>.</summary>
        [JsonPropertyName("movieInfoSource")] public string MovieInfoSource { get; set; } = "";
        [JsonPropertyName("tvInfoSource")] public string TvInfoSource { get; set; } = "";
        [JsonPropertyName("musicInfoSource")] public string MusicInfoSource { get; set; } = "";
        [JsonPropertyName("tmdbApiKey")] public string TmdbApiKey { get; set; } = "";
        [JsonPropertyName("omdbApiKey")] public string OmdbApiKey { get; set; } = "";
        /// <summary>Picture-in-picture corner: "Bottom right", "Bottom left", "Top right" or "Top left".</summary>
        [JsonPropertyName("pipPosition")] public string PipPosition { get; set; } = "Bottom right";
        /// <summary>Picture-in-picture size: "Small", "Medium" or "Large".</summary>
        [JsonPropertyName("pipSize")] public string PipSize { get; set; } = "Medium";
        [JsonPropertyName("resumePlayback")] public bool ResumePlayback { get; set; } = true;
        /// <summary>Percentage of a video that has to be played before it counts as watched.</summary>
        [JsonPropertyName("markWatchedPercent")] public int MarkWatchedPercent { get; set; } = 90;
        [JsonPropertyName("skipWatchedEpisodes")] public bool SkipWatchedEpisodes { get; set; } = true;
        /// <summary>Show subtitles when a video has them, and the preferred language ("Auto" = the player's default).</summary>
        [JsonPropertyName("subtitlesEnabled")] public bool SubtitlesEnabled { get; set; } = true;
        [JsonPropertyName("subtitleLanguage")] public string SubtitleLanguage { get; set; } = "Auto";

        /// <summary>Store page design: "Default", "Sony", "Xbox" or "Nintendo".</summary>
        [JsonPropertyName("storeTheme")] public string StoreTheme { get; set; } = "Default";

        /// <summary>Game Info card layout: "Default" or "PS5".</summary>
        [JsonPropertyName("gameInfoTheme")] public string GameInfoTheme { get; set; } = "Default";

        /// <summary>On-screen keyboard style: "Default" or "PS5".</summary>
        [JsonPropertyName("keyboardTheme")] public string KeyboardTheme { get; set; } = "Default";
        [JsonPropertyName("loginTheme")] public string LoginTheme { get; set; } = "Default";

        /// <summary>Style of quick menu overlay: "GameOS", "PS5", "XB360", "Wii", "Switch", "SteamBPM", or "XBOne".</summary>
        /// <summary>Quick guide actions switched off in Settings → Design → Quick Menu ⚙ (keys such as "screenshot", "record", "keyboard").</summary>
        [JsonPropertyName("quickMenuHiddenActions")] public List<string> QuickMenuHiddenActions { get; set; } = new();
        /// <summary>Settings → Games: minutes between background drive rescans (0 = only at startup).</summary>
        [JsonPropertyName("gameScanIntervalMinutes")] public int GameScanIntervalMinutes { get; set; } = 60;
        /// <summary>Settings → Games: "Games.Database" or "Cache only" for PC game metadata.</summary>
        [JsonPropertyName("gameMetadataProvider")] public string GameMetadataProvider { get; set; } = "Games.Database";
        /// <summary>Settings → Games: "Games.Database" or "Cache only" for ROM metadata.</summary>
        [JsonPropertyName("romMetadataProvider")] public string RomMetadataProvider { get; set; } = "Games.Database";
        [JsonPropertyName("quickMenuTheme")] public string QuickMenuTheme { get; set; } = "SteamBPM";

        /// <summary>Look of the Controller Profiles manager: "Default" or "Steam".</summary>
        [JsonPropertyName("controllerProfileTheme")] public string ControllerProfileTheme { get; set; } = "Default";
        /// <summary>Controller slot ("0"–"3") → name of the global profile assigned to it (empty = "Default").</summary>
        [JsonPropertyName("controllerAssignments")] public Dictionary<string, string> ControllerAssignments { get; set; } = new();

        /// <summary>
        /// When <see langword="true"/>, Game.OS reads the Ryujinx log file after each
        /// Switch game session and displays any relevant output in the launcher.
        /// </summary>
        [JsonPropertyName("readSwitchLog")] public bool ReadSwitchLog { get; set; } = false;

        /// <summary>How App Store apps install: "release" (latest GitHub release) or "source" (clone + build).</summary>
        [JsonPropertyName("appInstallMode")] public string AppInstallMode { get; set; } = "release";
        /// <summary>Keep the cloned source after a source build so the app can be rebuilt offline.</summary>
        [JsonPropertyName("keepAppSource")] public bool KeepAppSource { get; set; } = true;

        /// <summary>
        /// When <see langword="true"/>, all debug output, trace messages, and unhandled
        /// exceptions are written to <c>Dev.log</c> next to the launcher exe.
        /// Useful for diagnosing playback, network, and startup issues.
        /// </summary>
        [JsonPropertyName("devLogs")] public bool DevLogs { get; set; } = false;

        /// <summary>
        /// Apps to launch automatically after the user logs in (Settings › System › Startup).
        /// Includes built-in presets (Steam, Epic, Radmin VPN) and user-defined entries.
        /// </summary>
        [JsonPropertyName("startupApps")] public List<StartupAppEntry> StartupApps { get; set; } = new();

        /// <summary>Built-in browser settings (Settings → Browser).</summary>
        [JsonPropertyName("browser")]   public BrowserSettings  Browser   { get; set; } = new();
        /// <summary>Download manager / torrent / notification settings (Settings → Downloads).</summary>
        [JsonPropertyName("downloads")] public DownloadSettings Downloads { get; set; } = new();

        // ── Notifications ────────────────────────────────────────────────────

        /// <summary>Show a toast notification when a friend comes online.</summary>
        [JsonPropertyName("notifyFriendOnline")] public bool NotifyFriendOnline { get; set; } = true;

        /// <summary>Show a toast notification when a friend starts playing a game.</summary>
        [JsonPropertyName("notifyFriendGameStart")] public bool NotifyFriendGameStart { get; set; } = true;

        /// <summary>Show notifications for messages and invitations.</summary>
        [JsonPropertyName("notifyMessages")] public bool NotifyMessages { get; set; } = true;

        /// <summary>Show notifications when achievements are unlocked.</summary>
        [JsonPropertyName("notifyAchievements")] public bool NotifyAchievements { get; set; } = true;

        /// <summary>Broadcast a "now playing" presence update to friends when a game is launched.</summary>
        [JsonPropertyName("broadcastGameStart")] public bool BroadcastGameStart { get; set; } = false;

        /// <summary>Broadcast an online presence update to friends when the user first logs in.</summary>
        [JsonPropertyName("broadcastUserOnline")] public bool BroadcastUserOnline { get; set; } = false;

        /// <summary>Show a toast when Steam emulator achievement/stat files are detected on PC launch.</summary>
        [JsonPropertyName("notifySteamEmuStatus")] public bool NotifySteamEmuStatus { get; set; } = false;

        /// <summary>Show Exophase URL/scrape status toasts when a game session starts.</summary>
        [JsonPropertyName("notifyExophaseStatus")] public bool NotifyExophaseStatus { get; set; } = false;

        // ── Game Launch ──────────────────────────────────────────────────────

        /// <summary>
        /// When <see langword="true"/>, Game.OS minimizes to the background when a game
        /// launches and restores to full-screen when the game exits.
        /// </summary>
        [JsonPropertyName("minimizeOnGameLaunch")] public bool MinimizeOnGameLaunch { get; set; } = false;

        /// <summary>
        /// When <see langword="true"/>, Game.OS also watches for child processes spawned
        /// inside the game's folder (e.g. Plutonium, iw4x, Project BO4 mod clients) and
        /// continues tracking playtime until all related processes have exited.
        /// </summary>
        [JsonPropertyName("trackFolderProcesses")] public bool TrackFolderProcesses { get; set; } = true;

        // ── Third-party integrations (stored locally, never synced to cloud) ─

        /// <summary>
        /// Steam Web API key — stored locally only, never uploaded to the cloud.
        /// Used to fetch the user's Steam game library via the Steam Web API.
        /// Obtain yours at https://steamcommunity.com/dev/apikey
        /// </summary>
        [JsonPropertyName("steamApiKey")] public string SteamApiKey { get; set; } = "";

        /// <summary>IGDB (Twitch application) client id / secret — stored locally only. Used for game metadata lookups.</summary>
        [JsonPropertyName("igdbClientId")]     public string IgdbClientId     { get; set; } = "";
        [JsonPropertyName("igdbClientSecret")] public string IgdbClientSecret { get; set; } = "";
        /// <summary>Optional free keys for SteamGridDB (artwork) and TheGamesDB (metadata). Steam's store needs no key.</summary>
        [JsonPropertyName("steamGridDbApiKey")] public string SteamGridDbApiKey { get; set; } = "";
        [JsonPropertyName("theGamesDbApiKey")]  public string TheGamesDbApiKey  { get; set; } = "";

        /// <summary>
        /// Steam 64-bit User ID (SteamID64).  Used with the Steam Web API to fetch
        /// the user's owned games library.  Shown on the user's Steam profile page.
        /// Stored locally only, never uploaded to the cloud.
        /// </summary>
        [JsonPropertyName("steamUserId")] public string SteamUserId { get; set; } = "";

        /// <summary>
        /// Exophase profile identifier including the leading '#', e.g. "#2896888".
        /// Stored locally only and used to resolve per-user Exophase achievement pages.
        /// </summary>
        [JsonPropertyName("exophaseProfileId")] public string ExophaseProfileId { get; set; } = "";

        // ── Developer / Feature flags ────────────────────────────────────────

        /// <summary>
        /// When <see langword="true"/>, automatically syncs Steam playtime into Game.OS
        /// after each Steam library import (takes the maximum of local and Steam values).
        /// </summary>
        [JsonPropertyName("enableSteamSync")] public bool EnableSteamSync { get; set; } = true;

        /// <summary>
        /// When <see langword="true"/>, automatically records and syncs achievement
        /// unlocks detected from Xenia / Ryujinx log files.
        /// </summary>
        [JsonPropertyName("enableAchievementAutoSync")] public bool EnableAchievementAutoSync { get; set; } = true;

        /// <summary>
        /// When <see langword="true"/>, shows debug toast notifications for Ryujinx
        /// log detection and read status while Switch achievement polling is running.
        /// </summary>
        [JsonPropertyName("notifyRyujinxLogStatus")] public bool NotifyRyujinxLogStatus { get; set; } = false;

        /// <summary>
        /// Enables a Windows global Left Ctrl + Left Shift poller so the quick menu
        /// can be opened while another game window is focused.
        /// </summary>
        [JsonPropertyName("enableGlobalQuickMenuHotkey")] public bool EnableGlobalQuickMenuHotkey { get; set; } = false;

        /// <summary>
        /// When enabled, the quick-menu overlay uses the legacy activating behaviour,
        /// which can help on some systems but may pull exclusive fullscreen games out
        /// of the foreground.
        /// </summary>
        [JsonPropertyName("compatibilityOverlayMode")] public bool CompatibilityOverlayMode { get; set; } = false;

        /// <summary>
        /// When enabled, locally cached metadata is preferred for installed games so
        /// detail pages stay responsive and available offline.
        /// </summary>
        [JsonPropertyName("preferOfflineCachedMetadata")] public bool PreferOfflineCachedMetadata { get; set; } = true;

        /// <summary>
        /// When <see langword="true"/>, periodically polls cloud userdata updates in the
        /// background (sync-check + heartbeat). Set to <see langword="false"/> to only
        /// refresh when the user signs in or manually requests sync.
        /// </summary>
        [JsonPropertyName("enableBackgroundSyncChecks")] public bool EnableBackgroundSyncChecks { get; set; } = false;

        /// <summary>
        /// When <see langword="true"/>, performs background cover/metadata caching after
        /// login and local scan updates. Set to <see langword="false"/> to avoid startup
        /// caching passes and keep dashboard rendering responsive.
        /// </summary>
        [JsonPropertyName("enableBackgroundMetadataCaching")] public bool EnableBackgroundMetadataCaching { get; set; } = false;

        // ── Placeholder future feature ───────────────────────────────────────

        /// <summary>
        /// Placeholder for the upcoming Local Transfer feature (peer-to-peer game
        /// file sharing between devices on the same network).  Not yet implemented.
        /// </summary>
        [JsonPropertyName("localTransferEnabled")] public bool LocalTransferEnabled { get; set; } = false;

        // ── Scanner diagnostic logging ────────────────────────────────────────
        // Each flag gates a specific scanner's verbose output to Dev.log.
        // The "Advanced" companions additionally print every individual item found.

        /// <summary>Log Games-folder scan results (per-drive summary) to Dev.log.</summary>
        [JsonPropertyName("logGamesScanner")] public bool LogGamesScanner { get; set; } = false;

        /// <summary>Log every individual game found per drive when LogGamesScanner is on.</summary>
        [JsonPropertyName("logGamesScannerAdvanced")] public bool LogGamesScannerAdvanced { get; set; } = false;

        /// <summary>Log ROMs-folder scan results (per-drive, per-platform summary) to Dev.log.</summary>
        [JsonPropertyName("logRomsScanner")] public bool LogRomsScanner { get; set; } = false;

        /// <summary>Log every individual ROM found per drive when LogRomsScanner is on.</summary>
        [JsonPropertyName("logRomsScannerAdvanced")] public bool LogRomsScannerAdvanced { get; set; } = false;

        /// <summary>Log Repacks-folder scan results (per-drive summary) to Dev.log.</summary>
        [JsonPropertyName("logRepacksScanner")] public bool LogRepacksScanner { get; set; } = false;

        /// <summary>Log every individual repack found per drive when LogRepacksScanner is on.</summary>
        [JsonPropertyName("logRepacksScannerAdvanced")] public bool LogRepacksScannerAdvanced { get; set; } = false;

        /// <summary>Log local Steam (ACF + folder) scan results to Dev.log.</summary>
        [JsonPropertyName("logLocalSteamScanner")] public bool LogLocalSteamScanner { get; set; } = false;

        /// <summary>Log Steam Web API import results to Dev.log.</summary>
        [JsonPropertyName("logSteamApiScanner")] public bool LogSteamApiScanner { get; set; } = false;

        // ── Save-sync integration ────────────────────────────────────────────

        /// <summary>
        /// Full path to the <c>ludusavi.exe</c> (or <c>ludusavi</c> on Linux/macOS).
        /// When empty the launcher tries to invoke <c>ludusavi</c> from the system PATH.
        /// Stored locally only; never uploaded to the cloud.
        /// </summary>
        [JsonPropertyName("ludusaviPath")] public string LudusaviPath { get; set; } = "";

        /// <summary>
        /// When <see langword="true"/>, backup/restore operations require an explicit
        /// user confirmation (native prompt when available, otherwise an in-app
        /// fallback confirmation).  Defaults to <see langword="false"/> because
        /// ludusavi is invoked with <c>--force</c>, which is the same approach used
        /// in the PS5 OS reference implementation.
        /// </summary>
        [JsonPropertyName("requireCloudSaveConfirmation")] public bool RequireCloudSaveConfirmation { get; set; } = false;

        /// <summary>
        /// When <see langword="true"/> (default), Game.OS falls back to an in-app
        /// second-tap confirmation when native confirmation UI is unavailable.
        /// Disable only when you want native-confirmation-only behavior.
        /// </summary>
        [JsonPropertyName("allowCloudSaveInAppFallbackConfirmation")] public bool AllowCloudSaveInAppFallbackConfirmation { get; set; } = true;
    }

    // ── Game launch settings (saved locally per game title) ───────────────────

    /// <summary>
    /// Per-game launch settings persisted locally by <see cref="GameLauncher.Services.GameSettingsService"/>.
    /// Stores the preferred executable, launch arguments, and pre/post-launch entries.
    /// </summary>
    public class GameSettings
    {
        [JsonPropertyName("gameTitle")]   public string  GameTitle   { get; set; } = "";
        /// <summary>Full path to the preferred .exe or .bat used to launch this game.</summary>
        [JsonPropertyName("exePath")]     public string? ExePath     { get; set; }
        /// <summary>Command-line arguments passed to the executable on launch.</summary>
        [JsonPropertyName("exeArgs")]     public string? ExeArgs     { get; set; }
        /// <summary>How a PC game runs, chosen on first launch: "Steam", "Epic Games" or "exe". Null = not chosen yet.</summary>
        [JsonPropertyName("launchMode")]  public string? LaunchMode  { get; set; }
        /// <summary>User-chosen save file or folder ("Other" in the cloud menu); overrides auto-detected save locations.</summary>
        [JsonPropertyName("customSavePath")] public string? CustomSavePath { get; set; }
        /// <summary>Full path to the ROM file used when launching via an emulator.</summary>
        [JsonPropertyName("romPath")]     public string? RomPath     { get; set; }
        /// <summary>
        /// Name (EmulatorName label) of the preferred emulator to use for this game.
        /// When set, this overrides the default first-enabled emulator for the platform.
        /// </summary>
        [JsonPropertyName("preferredEmulatorName")] public string? PreferredEmulatorName { get; set; }
        /// <summary>PS2: launch the recompiled PC version by default. Null = not decided (uses it when built).</summary>
        [JsonPropertyName("preferRecomp")] public bool? PreferRecomp { get; set; }
        /// <summary>Apps/scripts to run <b>before</b> the game launches.</summary>
        [JsonPropertyName("preLaunch")]   public List<LaunchEntry> PreLaunch    { get; set; } = new();
        /// <summary>Apps/scripts to run <b>during</b> the game (e.g. overlay or server).</summary>
        [JsonPropertyName("duringLaunch")]public List<LaunchEntry> DuringLaunch { get; set; } = new();
        /// <summary>Apps/scripts to run <b>after</b> the game exits.</summary>
        [JsonPropertyName("postLaunch")]  public List<LaunchEntry> PostLaunch   { get; set; } = new();
        /// <summary>Legacy mod-client settings; only read to migrate a server file into <see cref="Servers"/> and never saved again.</summary>
        [JsonPropertyName("modClient")]   public ModClientConfig?  ModClient    { get; set; }
        /// <summary>Dedicated servers/scripts the launcher starts when a room is hosted. Saved with a name and on/off switch.</summary>
        [JsonPropertyName("servers")]     public List<GameServerEntry> Servers  { get; set; } = new();
        /// <summary>"Other services": run the game through PeerParty so its online services (Steam/Epic/EOS lobbies, invites, friends) work between copies.</summary>
        [JsonPropertyName("otherServices")] public bool OtherServices { get; set; }
        /// <summary>The game talks to its own online servers; Game OS's online helper only does local features (split screen, controllers, saves).</summary>
        [JsonPropertyName("officialServers")] public bool OfficialServers { get; set; }
        /// <summary>Key players meet under; empty = the exe's name.</summary>
        [JsonPropertyName("gameKey")] public string GameKey { get; set; } = "";
        /// <summary>Online layers turned off for this game (e.g. "steam", "eos").</summary>
        [JsonPropertyName("skipLayers")] public List<string> SkipLayers { get; set; } = new();
        /// <summary>PeerParty split-screen setup used when launching this game.</summary>
        [JsonPropertyName("splitScreen")] public SplitScreenSettings SplitScreen { get; set; } = new();
    }

    /// <summary>A saved dedicated-server script/exe for a game, with an on/off switch.</summary>
    public class GameServerEntry
    {
        [JsonPropertyName("id")]      public string Id      { get; set; } = Guid.NewGuid().ToString("N");
        [JsonPropertyName("name")]    public string Name    { get; set; } = "";
        [JsonPropertyName("enabled")] public bool   Enabled { get; set; } = true;
        /// <summary>.bat/.cmd/.ps1/.exe to run.</summary>
        [JsonPropertyName("file")]    public string File    { get; set; } = "";
        /// <summary>Arguments / commands; <c>$IP</c>/<c>{IP}</c> become the room's temporary virtual LAN address and <c>$PORT</c> the port.</summary>
        [JsonPropertyName("args")]    public string Args    { get; set; } = "";
        /// <summary>Port the server listens on; 0 = unknown.</summary>
        [JsonPropertyName("port")]    public int    Port    { get; set; }
    }

    /// <summary>PeerParty split-screen options: 2–4 copies of the game in one window, each with its own controller or keyboard.</summary>
    public class SplitScreenSettings
    {
        [JsonPropertyName("enabled")] public bool Enabled { get; set; }
        [JsonPropertyName("players")] public int  Players { get; set; } = 2;
        /// <summary>horizontal, vertical, top2, bottom2 or grid.</summary>
        [JsonPropertyName("layout")]  public string Layout { get; set; } = "horizontal";
        /// <summary>Monitor the window opens on (1 = main, 2.. left to right).</summary>
        [JsonPropertyName("monitor")] public int Monitor { get; set; } = 1;
        /// <summary>What each player plays with, in player order: "auto", "kbm" (keyboard and mouse) or "pad" (controller). Index 0 is player 1.</summary>
        [JsonPropertyName("inputs")]  public List<string> Inputs { get; set; } = new() { "auto", "auto", "auto", "auto" };
        /// <summary>Controllers only: the keyboard and mouse never reach the games.</summary>
        [JsonPropertyName("noKbm")]   public bool NoKbm { get; set; }
        /// <summary>Launch stagger: "" = smart, "0" = all at once, or seconds (1-60).</summary>
        [JsonPropertyName("stagger")] public string Stagger { get; set; } = "";
        [JsonPropertyName("noSync")]  public bool NoSync { get; set; }
        /// <summary>Per-pane render resolution percent (50-100); 0 = native.</summary>
        [JsonPropertyName("renderScale")] public int RenderScale { get; set; }
        [JsonPropertyName("noUpscale")] public bool NoUpscale { get; set; }
        /// <summary>Per-copy FPS cap: "" = match display, "1/2", "1/3" or 15-240.</summary>
        [JsonPropertyName("fps")]     public string Fps { get; set; } = "";
        [JsonPropertyName("noVramBudget")] public bool NoVramBudget { get; set; }
        [JsonPropertyName("noCpuBalance")] public bool NoCpuBalance { get; set; }
        /// <summary>Players 2-4 share player 1's saves instead of keeping their own.</summary>
        [JsonPropertyName("sharedSaves")] public bool SharedSaves { get; set; }
        /// <summary>Who plays as players 2-4: "" = Guest, or a Game OS account that has signed in on this PC. Player 1 is the signed-in user.</summary>
        [JsonPropertyName("profiles")] public List<string> Profiles { get; set; } = new() { "", "", "" };
    }

    /// <summary>
    /// Per-game mod-client configuration.
    /// Covers community multiplayer clients such as iw4x, iw7-mod, S4-Mod, Plutonium,
    /// T7x, H1-mod, H2M-Mod, and custom setups that route through Radmin VPN.
    /// </summary>
    public class ModClientConfig
    {
        /// <summary>User-visible name, e.g. "iw4x", "Plutonium", "T7x".</summary>
        [JsonPropertyName("name")]               public string  Name               { get; set; } = "";
        /// <summary>Full path to the mod-client executable (e.g. iw4x.exe, plutonium.exe).</summary>
        [JsonPropertyName("clientExe")]          public string  ClientExe          { get; set; } = "";
        /// <summary>
        /// Server-connect argument template.  Use <c>{IP}</c> as the placeholder for the
        /// resolved IP address, e.g.
        /// <list type="bullet">
        ///   <item>iw4x:   <c>connect {IP}</c></item>
        ///   <item>iw7-mod: <c>connect cpMode {IP}</c></item>
        ///   <item>Others:  <c>connect {IP}</c></item>
        /// </list>
        /// Leave blank to launch the client without a connect argument.
        /// </summary>
        [JsonPropertyName("connectArgTemplate")] public string  ConnectArgTemplate { get; set; } = "";
        /// <summary>
        /// IP address of the game server to connect to.
        /// For Radmin VPN setups this is the Radmin virtual IP.
        /// </summary>
        [JsonPropertyName("serverIp")]           public string  ServerIp           { get; set; } = "";
        /// <summary>When false the launcher ignores this config and launches the game normally.</summary>
        [JsonPropertyName("enabled")]            public bool    Enabled            { get; set; } = true;
        /// <summary>Optional dedicated-server file (.bat/.cmd/.exe) started when hosting a Group/LFG room for this game.</summary>
        [JsonPropertyName("serverFile")]         public string  ServerFile         { get; set; } = "";
        /// <summary>Arguments for <see cref="ServerFile"/>; <c>$IP</c>/<c>{IP}</c> become the room's temporary virtual address.</summary>
        [JsonPropertyName("serverArgs")]         public string  ServerArgs         { get; set; } = "";
        /// <summary>Start <see cref="ServerFile"/> automatically when a room is hosted.</summary>
        [JsonPropertyName("autoStartServer")]    public bool    AutoStartServer    { get; set; } = true;
        /// <summary>Port the dedicated server listens on (e.g. 28960). 0 = unknown: no port is appended or waited for.</summary>
        [JsonPropertyName("serverPort")]         public int     ServerPort         { get; set; }
    }

    /// <summary>
    /// One pre- or post-launch entry: an executable/script path with optional arguments
    /// and a human-readable label.
    /// </summary>
    public class LaunchEntry
    {
        [JsonPropertyName("label")]        public string  Label        { get; set; } = "";
        [JsonPropertyName("path")]         public string  Path         { get; set; } = "";
        [JsonPropertyName("arguments")]    public string? Arguments    { get; set; }
        [JsonPropertyName("enabled")]      public bool    Enabled      { get; set; } = true;
        /// <summary>
        /// When <see langword="true"/>, the launcher waits for this process to finish
        /// initialising (main window visible / input idle) before launching the game.
        /// Useful for Steam, Epic Games Launcher, etc. that need to be fully running first.
        /// </summary>
        [JsonPropertyName("waitForReady")] public bool    WaitForReady { get; set; } = false;
        /// <summary>
        /// When <see langword="true"/>, this entry represents a Steam launch action
        /// (steam://launch/{AppId}) rather than a local executable path.
        /// It is rendered with a Steam icon and no path-browse button.
        /// </summary>
        [JsonPropertyName("isSteamLaunch")] public bool   IsSteamLaunch { get; set; } = false;
    }

    /// <summary>
    /// One startup-app entry in Settings &gt; System.
    /// These apps are launched automatically after the user logs in.
    /// </summary>
    public class BrowserFavourite
    {
        [JsonPropertyName("title")] public string Title { get; set; } = "";
        [JsonPropertyName("url")]   public string Url   { get; set; } = "";
    }

    /// <summary>Settings for the built-in controller-friendly browser and its ad blocker.</summary>
    public class BrowserSettings
    {
        [JsonPropertyName("homePage")]        public string HomePage        { get; set; } = "https://duckduckgo.com";
        /// <summary>DuckDuckGo, Google, Bing or Brave.</summary>
        [JsonPropertyName("searchEngine")]    public string SearchEngine    { get; set; } = "DuckDuckGo";
        [JsonPropertyName("adBlock")]         public bool   AdBlockEnabled { get; set; } = true;
        /// <summary>Also hide ad containers (cosmetic filtering) and strip ad frames/scripts in the page.</summary>
        [JsonPropertyName("adBlockCosmetic")] public bool   AdBlockCosmetic { get; set; } = true;
        [JsonPropertyName("blockPopups")]     public bool   BlockPopups     { get; set; } = true;
        /// <summary>Hand file/torrent/magnet links to the Downloader instead of the page.</summary>
        [JsonPropertyName("interceptDownloads")] public bool InterceptDownloads { get; set; } = true;
        /// <summary>Virtual mouse speed (1–10).</summary>
        [JsonPropertyName("cursorSpeed")]     public int    CursorSpeed     { get; set; } = 6;
        /// <summary>Right-stick / edge scroll speed (1–10).</summary>
        [JsonPropertyName("scrollSpeed")]     public int    ScrollSpeed     { get; set; } = 6;
        [JsonPropertyName("showOnScreenKeyboard")] public bool ShowOnScreenKeyboard { get; set; } = true;
        /// <summary>Extra ad-block rules, one per line: a hostname (ads.example.com) or a CSS selector prefixed with "##".</summary>
        [JsonPropertyName("customFilters")]   public string CustomFilters   { get; set; } = "";
        /// <summary>Sites where the ad blocker is disabled, one hostname per line.</summary>
        [JsonPropertyName("allowList")]       public string AllowList       { get; set; } = "";
        [JsonPropertyName("favourites")]      public List<BrowserFavourite> Favourites { get; set; } = new();
    }

    /// <summary>Settings for the Downloader (direct + torrent), auto-extract and download notifications.</summary>
    public class DownloadSettings
    {
        /// <summary>Library root (contains Roms/ and Repacks/). Empty = auto-detect.</summary>
        [JsonPropertyName("rootFolder")]        public string RootFolder { get; set; } = "";
        /// <summary>true = download new versions of auto-update links automatically; false = only notify.</summary>
        [JsonPropertyName("autoUpdateDownload")] public bool AutoUpdateDownload { get; set; } = false;
        [JsonPropertyName("autoExtract")]       public bool   AutoExtract { get; set; } = true;
        [JsonPropertyName("deleteArchiveAfterExtract")] public bool DeleteArchiveAfterExtract { get; set; } = false;
        [JsonPropertyName("maxConcurrent")]     public int    MaxConcurrent { get; set; } = 3;
        /// <summary>Parallel connections used for one direct download when the server supports ranges.</summary>
        [JsonPropertyName("connections")]       public int    ConnectionsPerDownload { get; set; } = 8;
        /// <summary>Global direct-download speed limit in KB/s (0 = unlimited).</summary>
        [JsonPropertyName("speedLimitKBps")]    public int    SpeedLimitKBps { get; set; } = 0;

        [JsonPropertyName("enableTorrents")]    public bool   EnableTorrents { get; set; } = true;
        [JsonPropertyName("torrentPort")]       public int    TorrentPort { get; set; } = 55123;
        [JsonPropertyName("torrentDht")]        public bool   TorrentDht { get; set; } = true;
        [JsonPropertyName("torrentPortForwarding")] public bool TorrentPortForwarding { get; set; } = true;
        [JsonPropertyName("torrentMaxConnections")] public int TorrentMaxConnections { get; set; } = 150;
        [JsonPropertyName("torrentMaxDownKBps")] public int   TorrentMaxDownloadKBps { get; set; } = 0;
        [JsonPropertyName("torrentMaxUpKBps")]  public int    TorrentMaxUploadKBps { get; set; } = 0;
        [JsonPropertyName("torrentSeed")]       public bool   TorrentSeedAfterComplete { get; set; } = false;
        /// <summary>Stop seeding once this share ratio is reached (0 = seed until removed).</summary>
        [JsonPropertyName("torrentSeedRatio")]  public double TorrentSeedRatioLimit { get; set; } = 1.0;

        [JsonPropertyName("notifyStart")]       public bool   NotifyOnStart { get; set; } = true;
        [JsonPropertyName("notifyComplete")]    public bool   NotifyOnComplete { get; set; } = true;
        [JsonPropertyName("notifyFail")]        public bool   NotifyOnFail { get; set; } = true;
        [JsonPropertyName("notifyPause")]       public bool   NotifyOnPause { get; set; } = false;
    }

    public class StartupAppEntry
    {
        [JsonPropertyName("label")]        public string  Label        { get; set; } = "";
        [JsonPropertyName("path")]         public string  Path         { get; set; } = "";
        [JsonPropertyName("arguments")]    public string? Arguments    { get; set; }
        /// <summary>When true this entry is a built-in preset (Steam, Epic, Radmin).</summary>
        [JsonPropertyName("isPreset")]     public bool    IsPreset     { get; set; } = false;
        /// <summary>When true this preset (or custom app) is enabled and will be launched.</summary>
        [JsonPropertyName("enabled")]      public bool    Enabled      { get; set; } = false;
    }

    // ── App Store entry (from Koriebonx98/AppStore- repository) ──────────────

    /// <summary>An application entry from the public Koriebonx98/AppStore- repository.</summary>
    public class AppStoreEntry : System.ComponentModel.INotifyPropertyChanged, IStoreFocusable
    {
        public event System.ComponentModel.PropertyChangedEventHandler? PropertyChanged;
        private bool _isFocused;
        public bool IsFocused
        {
            get => _isFocused;
            set
            {
                if (_isFocused == value) return;
                _isFocused = value;
                PropertyChanged?.Invoke(this, new System.ComponentModel.PropertyChangedEventArgs(nameof(IsFocused)));
            }
        }

        [JsonPropertyName("Name")]               public string  Name              { get; set; } = "";
        [JsonPropertyName("GameName")]           public string  GameName          { get; set; } = "";
        [JsonPropertyName("Url")]                public string  Url               { get; set; } = "";
        [JsonPropertyName("Image")]              public string? Image             { get; set; }
        [JsonPropertyName("Genre")]              public string  Genre             { get; set; } = "";
        [JsonPropertyName("Type")]               public string  Type              { get; set; } = "";
        [JsonPropertyName("Platform")]           public string  Platform          { get; set; } = "";
        [JsonPropertyName("Desc")]               public string? Description       { get; set; }
        [JsonPropertyName("Emulator Platforms")] public string? EmulatorPlatforms { get; set; }

        /// <summary>
        /// Converts the GitHub HTML image URL (blob/main/…) to a raw.githubusercontent.com URL
        /// so Avalonia's Image control can download it directly.
        /// Already-raw URLs and non-GitHub URLs are returned unchanged.
        /// </summary>
        public string? RawImageUrl
        {
            get
            {
                if (string.IsNullOrEmpty(Image)) return null;

                // Already a raw URL — return as-is
                if (Image.StartsWith("https://raw.githubusercontent.com/", StringComparison.Ordinal))
                    return Image;

                // Convert html blob URL:
                // https://github.com/Owner/Repo/blob/main/path → https://raw.githubusercontent.com/Owner/Repo/main/path
                if (Image.StartsWith("https://github.com/", StringComparison.Ordinal) &&
                    Image.Contains("/blob/", StringComparison.Ordinal))
                {
                    return Image
                        .Replace("https://github.com/", "https://raw.githubusercontent.com/", StringComparison.Ordinal)
                        .Replace("/blob/", "/", StringComparison.Ordinal);
                }

                return Image;
            }
        }
    }

    /// <summary>A community mod link attached to a Games.Database entry ({ name, url, genres }).</summary>
    public class GameModEntry : System.ComponentModel.INotifyPropertyChanged
    {
        public event System.ComponentModel.PropertyChangedEventHandler? PropertyChanged;
        public string       Name   { get; set; } = "";
        public string       Url    { get; set; } = "";
        public string       Description { get; set; } = "";
        public string DisplayDescription => string.IsNullOrWhiteSpace(Description) ? "No description provided." : Description;
        private bool _isExpanded;
        /// <summary>Whether the website-style detail (description + open link) is shown under the card.</summary>
        public bool IsExpanded
        {
            get => _isExpanded;
            set
            {
                if (_isExpanded == value) return;
                _isExpanded = value;
                PropertyChanged?.Invoke(this, new(nameof(IsExpanded)));
                PropertyChanged?.Invoke(this, new(nameof(ExpandArrow)));
            }
        }
        public string ExpandArrow => IsExpanded ? "▴" : "▾";
        public List<string> Genres { get; set; } = new();
        /// <summary>Optional icon (e.g. the player's png in the Switch mods repo).</summary>
        public string? IconUrl { get; set; }
        public bool HasIcon => !string.IsNullOrEmpty(IconUrl);
        public bool NoIcon => !HasIcon;
        public bool IsSwitchRepoMod { get; set; }
        /// <summary>Filter bucket for the Browse tab (e.g. "Drivers", "Tracks").</summary>
        public string Group { get; set; } = "";
        /// <summary>Relative category/subject folders used when installing a Switch repository mod.</summary>
        public List<string> InstallFolders { get; set; } = new();
        public string GenresLabel => Genres.Count == 0 ? "" : string.Join(" · ", Genres);
    }

    /// <summary>A game entry from the public Koriebonx98/Games.Database repository.</summary>
    public class DatabaseGame
    {
        [JsonPropertyName("Title")]    public string? Title          { get; set; }
        [JsonPropertyName("TitleID")]  public string? TitleId        { get; set; }
        [JsonPropertyName("CoverUrl")] public string? CoverUrl       { get; set; }
        [JsonPropertyName("appid")]    public long?   AppId          { get; set; }
        /// <summary>Game description (extracted from Description or description field).</summary>
        public string?       Description     { get; set; }
        /// <summary>First trailer URL (from trailers array).</summary>
        public string?       TrailerUrl      { get; set; }
        /// <summary>Link to the achievements JSON file in Games.Database.</summary>
        public string?       AchievementsUrl { get; set; }
        /// <summary>Optional Exophase achievements/trophies page URL for the game.</summary>
        public string?       ExophaseUrl    { get; set; }
        /// <summary>IGDB rating normalised to 0–5 (0 = none), same rule as the website.</summary>
        public double        IgdbRating     { get; set; }
        /// <summary>Background/screenshot image URLs (from background_images array).</summary>
        public List<string>? Screenshots     { get; set; }
        /// <summary>Direct store page URL (e.g. Steam store page, Nintendo eShop, PlayStation Store).</summary>
        public string?       StorePageUrl    { get; set; }
        /// <summary>Game genre (e.g. "Action", "RPG"). Present in Xbox 360 and enriched databases.</summary>
        public string?       Genre           { get; set; }
        /// <summary>Release year string (e.g. "2020"), extracted from ReleaseDate or releaseDate field.</summary>
        public string?       ReleaseYear     { get; set; }
        /// <summary>Alternate / known titles for fuzzy matching (e.g. ["GoW", "God of War 2018"]).</summary>
        public List<string>? AlternateNames  { get; set; }
        /// <summary>Store categories such as "Exclusive", "Coming Soon", "Updated" (same field the website uses).</summary>
        public List<string>? Categories      { get; set; }
        /// <summary>Community mods ({ name, url, genres }) shown in the Game Info mod browser.</summary>
        public List<GameModEntry>? Mods      { get; set; }
        /// <summary>Last-modified timestamp from updated_at / updated / last_updated / modified.</summary>
        public string?       UpdatedAt       { get; set; }
    }

    /// <summary>
    /// Shared helpers for platform name handling, used by both
    /// <c>GameScannerService</c> and <c>GitHubDataService</c>.
    /// </summary>
    public static class PlatformHelper
    {
        /// <summary>
        /// Maps verbose RetroArch/Libretro-style platform folder names to the canonical
        /// Games.Database platform identifiers used in URL paths and the C# model.
        /// <para>
        /// Examples: "Microsoft - Xbox 360" → "Xbox 360", "Nintendo - Switch" → "Switch",
        /// "Sony - PlayStation 3" → "PS3".
        /// </para>
        /// Canonical names (e.g. "Xbox 360", "Switch") pass through unchanged.
        /// </summary>
        /// <summary>
        /// Removes trademark (™), registered trademark (®), and copyright (©) Unicode symbols
        /// from a game title for fuzzy matching purposes.
        /// For example: "Mario Kart™ 8 Deluxe" → "Mario Kart 8 Deluxe".
        /// </summary>
        public static string StripSpecialSymbols(string title)
        {
            if (string.IsNullOrEmpty(title)) return title;
            return _specialSymbolRegex.Replace(title, "").Trim();
        }

        // Matches ™ (U+2122), ® (U+00AE), © (U+00A9)
        private static readonly System.Text.RegularExpressions.Regex _specialSymbolRegex =
            new(@"[™®©]", System.Text.RegularExpressions.RegexOptions.Compiled);

        /// <summary>
        /// Produces a stable comparison key for fuzzy game-title matching and deduplication.
        /// Handles subtitle separator variants, trademark symbols, select metadata suffixes,
        /// and punctuation/spacing differences.
        /// </summary>
        public static string NormalizeTitleForComparison(string title)
        {
            if (string.IsNullOrWhiteSpace(title)) return string.Empty;

            string normalized = WebUtility.HtmlDecode(title.Trim());
            normalized = _titleSeparatorRegex.Replace(normalized, "$1: $2");
            normalized = StripSpecialSymbols(normalized);
            normalized = StripKnownVariantSuffixes(normalized);

            while (true)
            {
                var match = _trailingParentheticalRegex.Match(normalized);
                if (!match.Success) break;
                if (!ShouldTrimTrailingParenthetical(match.Groups[1].Value)) break;
                normalized = normalized[..match.Index].TrimEnd();
            }

            normalized = _nonAlphanumericRegex.Replace(normalized, "");
            return normalized.ToLowerInvariant();
        }

        private static string StripKnownVariantSuffixes(string title)
        {
            if (string.IsNullOrWhiteSpace(title))
                return title;

            string normalized = title.Trim();
            bool isCallOfDuty = normalized.Contains("call of duty", StringComparison.OrdinalIgnoreCase);
            if (!isCallOfDuty)
                return normalized;

            while (true)
            {
                var trimmed = _callOfDutyModeSuffixRegex.Replace(normalized, "").TrimEnd();
                if (trimmed.Length == normalized.Length)
                    break;
                normalized = trimmed;
            }

            return normalized;
        }

        private static bool ShouldTrimTrailingParenthetical(string inner)
        {
            string value = inner.Trim();
            if (string.IsNullOrEmpty(value)) return true;

            // Version/build style tags, e.g. "(1.16.2)", "(v2.0)".
            if (_versionLikeRegex.IsMatch(value)) return true;

            // Mode-token lists, e.g. "(MP,Zm,SP)".
            var tokens = value
                .Split(new[] { ',', '/', ';', '|', '+' }, StringSplitOptions.RemoveEmptyEntries)
                .Select(t => t.Trim())
                .Where(t => t.Length > 0)
                .ToArray();

            if (tokens.Length >= 2 && tokens.All(t => t.Length <= 4 && _shortTokenRegex.IsMatch(t)))
                return true;

            return _knownModeTagRegex.IsMatch(value) || _regionTagRegex.IsMatch(value);
        }

        private static readonly Regex _regionTagRegex =
            new(@"^(?:usa|us|europe|eu|japan|jpn|world|pal|ntsc(?:-[a-z])?|region\s*free|multi-?\d*|en(?:,\s*[a-z]{2})*)$",
                RegexOptions.Compiled | RegexOptions.IgnoreCase);

        private static readonly Regex _titleSeparatorRegex =
            new(@"^(.+?)\s[-:]\s(.+)$", RegexOptions.Compiled);

        private static readonly Regex _trailingParentheticalRegex =
            new(@"\s*\(([^()]*)\)\s*$", RegexOptions.Compiled);

        private static readonly Regex _versionLikeRegex =
            new(@"(?:\d+\.\d+)|(?:^v(?:ersion)?\s*\d+)", RegexOptions.Compiled | RegexOptions.IgnoreCase);

        private static readonly Regex _shortTokenRegex =
            new(@"^[a-z0-9]+$", RegexOptions.Compiled | RegexOptions.IgnoreCase);

        private static readonly Regex _knownModeTagRegex =
            new(@"^(?:mp|sp|zm|coop|co-op|multiplayer|singleplayer)$", RegexOptions.Compiled | RegexOptions.IgnoreCase);

        private static readonly Regex _callOfDutyModeSuffixRegex =
            new(@"\s*(?:[-:]\s*|\s+\()\b(?:multiplayer|zombies|singleplayer|sp|mp|zm|sp\.mp\.mod|coop|co-op)\b\)?\s*$",
                RegexOptions.Compiled | RegexOptions.IgnoreCase);

        private static readonly Regex _nonAlphanumericRegex =
            new(@"[^\p{L}\p{Nd}]+", RegexOptions.Compiled);

        public static string NormalizePlatform(string platform)
        {
            if (string.IsNullOrEmpty(platform)) return platform;
            // Case-insensitive comparison so user folder names like
            // "Sony - Playstation 4" (lowercase 's') map correctly to "PS4".
            // Also handles abbreviated/truncated values (e.g. "S" → "Switch",
            // "2" → "PS2") that can appear when platform tags are cut off.
            return platform.Trim().ToLowerInvariant() switch
            {
                // ── Verbose RetroArch/Libretro-style names ─────────────────
                "microsoft - xbox 360"          => "Xbox 360",
                "microsoft - xbox one"          => "Xbox One",
                "nintendo - switch"             => "Switch",
                "nintendo - switch 2"           => "Nintendo - Switch 2",
                "nintendo switch 2"             => "Nintendo - Switch 2",
                "switch 2"                      => "Nintendo - Switch 2",
                "switch2"                       => "Nintendo - Switch 2",
                "sony - playstation"            => "PS1",
                "sony - playstation 2"          => "PS2",
                "sony - playstation 3"          => "PS3",
                "sony - playstation 4"          => "PS4",
                "sony - playstation 5"          => "PS5",
                "playstation 3"                 => "PS3",
                "playstation 4"                 => "PS4",
                "playstation 5"                 => "PS5",
                "sony - psp"                    => "PSP",
                "sony - ps vita"                => "PS Vita",
                "sony - playstation vita"       => "PS Vita",
                "nintendo - gamecube"           => "GameCube",
                "nintendo gamecube"             => "GameCube",
                "nintendo - wii"                => "Wii",
                // ── Common shortened aliases ───────────────────────────────
                "pc"                            => "PC",
                "ps1"                           => "PS1",
                "ps2"                           => "PS2",
                "ps3"                           => "PS3",
                "ps4"                           => "PS4",
                "ps5"                           => "PS5",
                "psp"                           => "PSP",
                "ps vita"                       => "PS Vita",
                "vita"                          => "PS Vita",
                "switch"                        => "Switch",
                "xbox 360"                      => "Xbox 360",
                "xbox360"                       => "Xbox 360",
                "xbox one"                      => "Xbox One",
                "xbone"                         => "Xbox One",
                "gamecube"                      => "GameCube",
                "gc"                            => "GameCube",
                "wii"                           => "Wii",
                // ── Single-character / truncated tags ─────────────────────
                // "S" → Switch, "2" → PS2, "3" → PS3, "4" → PS4, "5" → PS5
                "s"                             => "Switch",
                "2"                             => "PS2",
                "3"                             => "PS3",
                "4"                             => "PS4",
                "5"                             => "PS5",
                _                               => platform,
            };
        }
    }

    // ── Emulator Settings ────────────────────────────────────────────────────

    /// <summary>
    /// Per-platform emulator configuration persisted locally.
    /// Used by the Settings page so users can configure which emulator to
    /// use for each non-PC platform (PS1, PS2, PS3, PS4, Switch, etc.).
    /// </summary>
    public class EmulatorSettings
    {
        [JsonPropertyName("platform")]       public string  Platform      { get; set; } = "";
        /// <summary>Full path to the emulator executable.</summary>
        [JsonPropertyName("emulatorPath")]   public string  EmulatorPath  { get; set; } = "";
        /// <summary>Command-line arguments template; use {rom} as placeholder for the ROM path.</summary>
        [JsonPropertyName("arguments")]      public string  Arguments     { get; set; } = "{rom}";
        /// <summary>Optional name label for display (e.g. "PCSX2 2.x", "Ryujinx").</summary>
        [JsonPropertyName("emulatorName")]   public string  EmulatorName  { get; set; } = "";
        /// <summary>Whether this emulator is enabled and should be used to launch ROMs.</summary>
        [JsonPropertyName("enabled")]        public bool    Enabled       { get; set; } = true;
        /// <summary>
        /// Root folder where this emulator stores save data, e.g.
        /// <c>%AppData%\Ryujinx\bis\user\save</c>.
        /// Used by <c>EmulatorSavePathResolver</c> to locate per-game saves
        /// via TitleID without relying on ludusavi's manifest lookup.
        /// </summary>
        [JsonPropertyName("saveDataPath")]   public string  SaveDataPath  { get; set; } = "";
        /// <summary>
        /// Xenia user profile ID (e.g. "E03000003D7E0695").
        /// Used by <c>EmulatorSavePathResolver</c> to locate Xbox 360 saves under
        /// the canonical Xenia layout (typically <c>{saveDataPath}/Content/{xeniaProfileId}/{titleId}/</c>).
        /// </summary>
        [JsonPropertyName("xeniaProfileId")] public string  XeniaProfileId { get; set; } = "";
        /// <summary>
        /// RPCS3 user profile ID (defaults to "00000001" when empty).
        /// Used by <c>EmulatorSavePathResolver</c> to locate PS3 saves under
        /// <c>{saveDataPath}/dev_hdd0/home/{rpcs3ProfileId}/savedata/{titleId}/</c>.
        /// </summary>
        [JsonPropertyName("rpcs3ProfileId")] public string  Rpcs3ProfileId { get; set; } = "";
        /// <summary>
        /// Additional ROM file extensions recognised by this emulator (e.g. ".rvz", ".gcm").
        /// Used by the game scanner to detect ROM files for this platform when the extension
        /// is not in the built-in extension list.  Each entry should start with a leading dot.
        /// </summary>
        [JsonPropertyName("romTypes")]       public List<string> RomTypes { get; set; } = new();
    }

    // ── Playtime session ─────────────────────────────────────────────────────

    /// <summary>
    /// A single recorded play session stored locally.
    /// Accumulated into <see cref="Game.PlaytimeMinutes"/> and used to set
    /// <see cref="Game.LastPlayedAt"/>.
    /// </summary>
    public class PlaySession
    {
        [JsonPropertyName("platform")]       public string Platform      { get; set; } = "";
        [JsonPropertyName("title")]          public string Title         { get; set; } = "";
        [JsonPropertyName("startedAt")]      public string StartedAt     { get; set; } = "";
        [JsonPropertyName("endedAt")]        public string EndedAt       { get; set; } = "";
        [JsonPropertyName("minutes")]        public int    Minutes       { get; set; }
        /// <summary>
        /// When <c>true</c>, this is a periodic checkpoint entry that may be superseded
        /// by the final session record once the game closes cleanly.  Checkpoints are
        /// excluded from playtime totals and not shown in history to avoid double-counting.
        /// </summary>
        [JsonPropertyName("isCheckpoint")]   public bool   IsCheckpoint  { get; set; }
    }

    // ── Gamer Score ───────────────────────────────────────────────────────────

    /// <summary>
    /// Computed Gamer Score for a user — a unique system that mixes playtime,
    /// achievement unlocks, and challenges into a single prestige value.
    ///
    /// Formula (subject to tuning):
    ///   PlaytimePoints  = totalMinutesPlayed / 10   (1 point per 10 minutes played)
    ///   AchievementPoints = unlockedAchievements * 15
    ///   Total = PlaytimePoints + AchievementPoints
    ///
    /// Challenges are not yet implemented; their weight is reserved for a future update.
    /// </summary>
    public class GamerScore
    {
        /// <summary>Total Gamer Score points.</summary>
        public int Total            { get; set; }
        /// <summary>Points earned from playtime (1 per 10 minutes played).</summary>
        public int PlaytimePoints   { get; set; }
        /// <summary>Points earned from unlocked achievements (15 per achievement).</summary>
        public int AchievementPoints{ get; set; }
        /// <summary>Human-readable label, e.g. "1 250 GS".</summary>
        public string Label         => $"{Total:N0} GS";

        /// <summary>
        /// Computes the Gamer Score from <paramref name="totalPlaytimeMinutes"/> and
        /// <paramref name="unlockedAchievementCount"/>.
        /// </summary>
        public static GamerScore Compute(int totalPlaytimeMinutes, int unlockedAchievementCount)
        {
            int pt  = totalPlaytimeMinutes / 10;
            int ach = unlockedAchievementCount * 15;
            return new GamerScore
            {
                PlaytimePoints    = pt,
                AchievementPoints = ach,
                Total             = pt + ach,
            };
        }

        /// <summary>Formats an integer GamerScore total into a human-readable label, e.g. "1,250 GS".</summary>
        public static string FormatLabel(int total) => $"{total:N0} GS";
    }

    // ── Wallet ────────────────────────────────────────────────────────────────

    /// <summary>
    /// The user's in-app Wallet, containing a Coins balance that can be spent on
    /// cosmetic items (intro videos, banners, profile pictures, etc.).
    ///
    /// Coins are earned automatically as Gamer Score increases — every 100 GS awards
    /// 10 Coins.  The actual purchase flow for cosmetics is not yet implemented;
    /// this model exists to make the system ready for that future feature.
    /// </summary>
    public class Wallet
    {
        /// <summary>Current coin balance.</summary>
        [JsonPropertyName("coins")] public int Coins { get; set; }

        /// <summary>Human-readable label, e.g. "💰 250 Coins".</summary>
        public string Label => $"💰 {Coins:N0} Coins";

        /// <summary>
        /// Derives the expected coin balance from <paramref name="gamerScore"/>.
        /// Awards 10 Coins per 100 GS.  Actual balance may differ if coins have
        /// been spent; the returned value is the maximum earnable coins.
        /// </summary>
        public static int CoinsFromScore(int gamerScore) => (gamerScore / 100) * 10;
    }

    // ── Per-game review ────────────────────────────────────────────────────────

    /// <summary>
    /// A per-game user review, stored locally in
    /// <c>Data/GameCache/{platform}/{title}/reviews.json</c> and optionally uploaded
    /// to the Games.Database repository via <see cref="GameLauncher.Services.GitHubDataService"/>.
    /// </summary>
    public class GameReview
    {
        [JsonPropertyName("username")]  public string  Username  { get; set; } = "";
        /// <summary>Star rating from 1 (terrible) to 5 (excellent).</summary>
        [JsonPropertyName("rating")]    public int     Rating    { get; set; }
        /// <summary>Free-text review note (optional, may be empty).</summary>
        [JsonPropertyName("note")]      public string  Note      { get; set; } = "";
        [JsonPropertyName("createdAt")] public string  CreatedAt { get; set; } =
            DateTime.UtcNow.ToString("o");

        /// <summary>Returns the <see cref="Rating"/> rendered as Unicode stars, e.g. "★★★☆☆".</summary>
        [JsonIgnore] public string StarLabel =>
            new string('★', Rating) + new string('☆', 5 - Rating);
    }

    // ── Game compatibility report ──────────────────────────────────────────────

    /// <summary>
    /// A per-game compatibility report submitted by a user.  Records the hardware
    /// configuration and observed performance so others can estimate what to expect.
    /// Stored locally in <c>Data/GameCache/{platform}/{title}/compatibility.json</c>
    /// and uploaded to the Games.Database via
    /// <see cref="GameLauncher.Services.GitHubDataService"/>.
    /// </summary>
    public class GameCompatibility
    {
        [JsonPropertyName("cpu")]              public string  Cpu              { get; set; } = "";
        [JsonPropertyName("gpu")]              public string  Gpu              { get; set; } = "";
        [JsonPropertyName("ramGb")]            public int     RamGb            { get; set; }
        /// <summary>Storage type: "HDD", "SSD", "NVMe", or "".</summary>
        [JsonPropertyName("storageType")]      public string  StorageType      { get; set; } = "";
        [JsonPropertyName("resolutionWidth")]  public int     ResolutionWidth  { get; set; }
        [JsonPropertyName("resolutionHeight")] public int     ResolutionHeight { get; set; }
        /// <summary>Observed frames-per-second (0 = not measured).</summary>
        [JsonPropertyName("fps")]              public int     Fps              { get; set; }
        [JsonPropertyName("platform")]         public string  Platform         { get; set; } = "";
        /// <summary>Emulator name for non-PC platforms (e.g. "Ryujinx", "Xenia").</summary>
        [JsonPropertyName("emulator")]         public string? Emulator         { get; set; }
        [JsonPropertyName("userId")]           public string  UserId           { get; set; } = "";
        [JsonPropertyName("createdAt")]        public string  CreatedAt        { get; set; } =
            DateTime.UtcNow.ToString("o");

        /// <summary>Human-readable summary, e.g. "1920×1080 · 60 fps · SSD".</summary>
        [JsonIgnore] public string Summary =>
            $"{ResolutionWidth}×{ResolutionHeight}" +
            (Fps > 0 ? $" · {Fps} fps" : "") +
            (!string.IsNullOrEmpty(StorageType) ? $" · {StorageType}" : "") +
            (!string.IsNullOrEmpty(Emulator) ? $" · {Emulator}" : "");
    }

    // ── Controller profiles ────────────────────────────────────────────────────

    /// <summary>
    /// Per-event action strings for a single controller button.
    /// Values follow the Game.OS.Input mapping format:
    ///   "Empty"            – do nothing
    ///   "Key:Enter"        – send a single keystroke (+ combos: "Key:Ctrl+Shift+Esc")
    ///   "Mouse:LeftClick"  – mouse click
    ///   "Launch:path"      – launch an executable
    /// </summary>
    public class ControllerButtonAction
    {
        [JsonPropertyName("press")]   public string Press   { get; set; } = "Empty";
        [JsonPropertyName("hold")]    public string Hold    { get; set; } = "Empty";
        [JsonPropertyName("release")] public string Release { get; set; } = "Empty";
        [JsonPropertyName("double")]  public string Double  { get; set; } = "Empty";
    }

    /// <summary>
    /// A named controller remapping profile for a specific game.
    /// Compatible with the Game.OS.Input companion app format (SharpDX.XInput-based).
    ///
    /// Stored locally in <c>Data/GameCache/{platform}/{title}/controller-profiles.json</c>.
    /// Can be synced to the user's private cloud repo and shared to the public Games.Database.
    /// </summary>
    public class ControllerProfile
    {
        /// <summary>Human-readable name chosen by the author, e.g. "Default" or "FPS Setup".</summary>
        [JsonPropertyName("profileName")]             public string ProfileName             { get; set; } = "Default";
        /// <summary>Optional description of what the profile is for.</summary>
        [JsonPropertyName("description")]             public string Description             { get; set; } = "";
        /// <summary>Username of the person who created this profile.</summary>
        [JsonPropertyName("author")]                  public string Author                  { get; set; } = "";
        [JsonPropertyName("createdAt")]               public string CreatedAt               { get; set; } =
            DateTime.UtcNow.ToString("o");
        /// <summary>
        /// Optional process name filter (e.g. "ryujinx").
        /// When set and <see cref="ApplyOnlyWhenForeground"/> is <c>true</c>, the profile
        /// only injects inputs when that process is the foreground window.
        /// </summary>
        [JsonPropertyName("processName")]             public string ProcessName             { get; set; } = "";
        [JsonPropertyName("applyOnlyWhenForeground")] public bool   ApplyOnlyWhenForeground { get; set; } = false;
        /// <summary>Where the profile came from: "Custom", "Default" or "Steam" (imported Steam Input config).</summary>
        [JsonPropertyName("source")]                  public string Source                  { get; set; } = "Custom";
        /// <summary>
        /// Button → action map.  Keys are button names used by SharpDX.XInput / Game.OS.Input:
        /// A, B, X, Y, DPadUp, DPadDown, DPadLeft, DPadRight,
        /// LeftShoulder, RightShoulder, LeftTrigger, RightTrigger,
        /// LeftThumb, RightThumb, Start, Back.
        /// </summary>
        [JsonPropertyName("mappings")]                public Dictionary<string, ControllerButtonAction> Mappings { get; set; } = new();
    }
}
