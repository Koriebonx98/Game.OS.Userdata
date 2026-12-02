using System;
using System.Linq;
using System.IO;
using System.Text.Json;
using System.Security.Cryptography;
using System.Text;
using System.Reflection;
using System.Threading.Tasks;
using GameLauncher.Models;
using GameLauncher.Services;
using GameLauncher.ViewModels;

class Program
{
    static async Task<int> Main()
    {
        var defaults = JsonSerializer.Deserialize<AppSettings>("{}")!;
        Check(defaults.QuickMenuTheme == "SteamBPM" && defaults.NotifyFriendOnline && defaults.NotifyFriendGameStart &&
              defaults.NotifyMessages && defaults.NotifyAchievements,
            "missing settings use Steam and enable friend notifications");
        var saved = JsonSerializer.Deserialize<AppSettings>("{\"quickMenuTheme\":\"PS5\",\"notifyFriendOnline\":false}")!;
        Check(saved.QuickMenuTheme == "PS5" && !saved.NotifyFriendOnline,
            "explicit quick menu and notification choices are preserved");

        var coverUser = "cover-test-" + Guid.NewGuid().ToString("N");
        var coverFile = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "GameOS", "CoverOverrides",
            Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(coverUser))) + ".json");
        try
        {
            LocalCoverService.Set(coverUser, "PC", "Example", "https://example.com/cover.jpg");
            Check(LocalCoverService.Get(coverUser, "PS3", "Example") == null, "local covers are platform-specific");
            Check(LocalCoverService.Get(coverUser + "-other", "PC", "Example") == null, "local covers are account-specific");
            Check(LocalCoverService.Get(coverUser, "PC", "Example") == "https://example.com/cover.jpg",
                "local cover survives a reload");
            try
            {
                LocalCoverService.Set(coverUser, "PC", "Example", "file:///bad");
                throw new InvalidOperationException("invalid cover URL was accepted");
            }
            catch (ArgumentException) { }
            Check(LocalCoverService.Get(coverUser, "PC", "Example") == "https://example.com/cover.jpg",
                "invalid cover URL does not replace the saved selection");
            var detail = new GameDetailViewModel { Title = "Example", Platform = "PC" };
            detail.SetCurrentUser(coverUser);
            typeof(GameDetailViewModel).GetMethod("SetCoverIdentity", BindingFlags.Instance | BindingFlags.NonPublic)!.Invoke(detail, null);
            typeof(GameDetailViewModel).GetField("_reportKind", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(detail, "Wrong picture");
            var selected = new PictureChoiceVm(new PictureOption { Url = "https://example.com/new.jpg" }, _ => { });
            typeof(GameDetailViewModel).GetMethod("ChoosePicture", BindingFlags.Instance | BindingFlags.NonPublic)!.Invoke(detail, new object[] { selected });
            Check(detail.CoverUrl == "https://example.com/new.jpg" &&
                  LocalCoverService.Get(coverUser, "PC", "Example") == detail.CoverUrl,
                "selecting a report picture applies and saves it without submitting");
            detail.EnrichFromDatabaseGame(new DatabaseGame { Title = "Example", CoverUrl = "https://example.com/database.jpg" });
            Check(detail.CoverUrl == "https://example.com/new.jpg", "saved cover overrides the database cover");
        }
        finally { File.Delete(coverFile); }

        var keyboard = new OnScreenKeyboardViewModel();
        string entered = "";
        keyboard.Open("", "Edit", text => entered = text);
        foreach (var symbol in new[] { "\\", "!", "[", "]", "\"", "Newline" })
            keyboard.PressTapped(keyboard.Rows.SelectMany(row => row.Keys).Single(key => key.Label == symbol));
        Check(entered == "\\![]\"\n", "controller keyboard can enter paths, symbols and multiline text");
        keyboard.Close();

        var dir = Path.Combine(Path.GetTempPath(), "gameos-browser-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            File.WriteAllText(Path.Combine(dir, "video.mp4"), "");
            File.WriteAllText(Path.Combine(dir, "other.bin"), "");
            string? picked = null;
            var browser = new FolderBrowserViewModel();
            browser.Open("Select", false, new[] { ".mp4" }, p => picked = p, allowAllFiles: true);
            var root = Path.GetPathRoot(dir)!;
            var path = root;
            var parts = Path.GetRelativePath(root, dir).Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries);
            foreach (var part in new[] { "" }.Concat(parts))
            {
                if (part.Length > 0) path = Path.Combine(path, part);
                browser.SelectedIndex = browser.Entries.ToList().FindIndex(e =>
                    string.Equals(e.Path?.TrimEnd(Path.DirectorySeparatorChar), path.TrimEnd(Path.DirectorySeparatorChar), StringComparison.OrdinalIgnoreCase));
                Check(browser.SelectedIndex >= 0, "browser can navigate to test folder");
                browser.Activate();
            }
            Check(browser.Entries.Any(e => e.Name == "video.mp4") && !browser.Entries.Any(e => e.Name == "other.bin"),
                "browser filters supported files");
            browser.HandleKey("X");
            Check(browser.Entries.Any(e => e.Name == "other.bin"), "browser can show all files");
            browser.SelectedIndex = browser.Entries.ToList().FindIndex(e => e.Name == "other.bin");
            browser.Activate();
            Check(picked == Path.Combine(dir, "other.bin") && !browser.IsOpen, "browser selects an unfiltered file");
            browser.Open("Select", false, new[] { ".mp4" }, _ => throw new InvalidOperationException("cancel invoked callback"), true);
            browser.Close();
        }
        finally
        {
            File.Delete(Path.Combine(dir, "video.mp4"));
            File.Delete(Path.Combine(dir, "other.bin"));
            Directory.Delete(dir);
        }

        foreach (var theme in new[] { "PS5", "PS6", "GameOS", "Switch", "SteamBPM", "XBOne", "Wii" })
        {
            var vm = new QuickMenuViewModel
            {
                QuickMenuTheme = theme,
                CurrentGameTitle = "Ghosts",
                CurrentGamePlatform = "PC",
                IsPlayingGame = true,
            };
            for (int i = 1; i <= 7; i++)
                vm.Friends.Add(new FriendPresenceVm { Username = $"friend{i}" });

            string? invited = null, game = null, connection = null;
            vm.OnInviteFriend = (friend, title, platform, method) =>
            {
                invited = friend;
                game = title;
                connection = method;
                return Task.FromResult(true);
            };

            if (theme == "Wii")
            {
                vm.HubActions.Single(a => a.Title == "Friends").Run!();
                Check(vm.IsFriendsPage, "Wii friends action opens the invite list");
            }
            else vm.ActivePage = "friends";

            var action = vm.HubActions.Single(a => a.Title == "Invite friend7");
            vm.HubActionIndex = vm.HubActions.IndexOf(action);
            action.Run!();
            Check(invited == "friend7" && game == "Ghosts" && connection == "Game.OS room",
                $"{theme} invites every friend through the room handler");
            Check(vm.InviteStatusMessage.Contains("Invite sent") &&
                  vm.HubActions[vm.HubActionIndex].Title == "Invite friend7",
                $"{theme} shows the result without losing the selection");

            vm.IsPlayingGame = false;
            vm.CurrentGameTitle = "";
            invited = null;
            await vm.InviteFriendCommand.ExecuteAsync("friend7");
            Check(invited == null && vm.InviteStatusMessage.Contains("Start a game"),
                $"{theme} does not send an invite without a game");

            vm.CurrentGameTitle = "Ghosts";
            vm.IsPlayingGame = true;
            vm.OnInviteFriend = (_, _, _, _) => throw new InvalidOperationException("Room unavailable");
            await vm.InviteFriendCommand.ExecuteAsync("friend7");
            Check(vm.InviteStatusMessage.Contains("Room unavailable") &&
                  vm.HubActions[vm.HubActionIndex].Title == "Invite friend7",
                $"{theme} shows room errors without losing the selection");
        }

        var xbox = new QuickMenuViewModel
        {
            QuickMenuTheme = "XB360", CurrentGameTitle = "Ghosts", CurrentGamePlatform = "PC",
            IsPlayingGame = true, Xb360FriendsSubMode = true,
        };
        xbox.Friends.Add(new FriendPresenceVm { Username = "friend" });
        string? recipient = null;
        xbox.OnInviteFriend = (friend, _, _, method) =>
        {
            recipient = method == "Game.OS room" ? friend : null;
            return Task.FromResult(true);
        };
        xbox.ActivateXb360FriendItem();
        xbox.MoveXb360FriendSelection(1);
        xbox.ActivateXb360FriendItem();
        Check(recipient == "friend", "Xbox 360 controller invite uses the room handler");
        return 0;
    }

    static void Check(bool condition, string description)
    {
        if (!condition) throw new InvalidOperationException(description);
        Console.WriteLine("PASS " + description);
    }
}
