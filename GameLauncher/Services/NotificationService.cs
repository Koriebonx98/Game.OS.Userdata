using System;
using GameLauncher.Views;

namespace GameLauncher.Services;

/// <summary>Shows Game OS notification banners without relying on the desktop shell.</summary>
public static class NotificationService
{
    public static void ShowMessageNotification(string senderUsername, string messagePreview)
    {
        if (AppSettingsService.Load().NotifyMessages) NotificationBanner.Enqueue(senderUsername, messagePreview);
    }

    public static void ShowFriendOnlineNotification(string friendUsername) =>
        NotificationBanner.Enqueue("Friend online", $"{friendUsername} is now online on Game.OS");

    public static void ShowFriendOfflineNotification(string friendUsername) =>
        NotificationBanner.Enqueue("Friend offline", $"{friendUsername} is now offline on Game.OS");

    public static void ShowFriendGameStartNotification(string friendUsername, string gameTitle) =>
        NotificationBanner.Enqueue($"{friendUsername} is now playing", gameTitle);

    public static void ShowAchievementUnlockedNotification(string achievementName, string gameTitle)
    {
        if (AppSettingsService.Load().NotifyAchievements)
            NotificationBanner.Enqueue("Achievement unlocked", $"{achievementName}  ·  {gameTitle}");
    }

    public static void ShowGameSessionStartedNotification(string gameTitle) =>
        NotificationBanner.Enqueue("Now playing", gameTitle);

    public static void ShowSessionEndedNotification(string gameTitle, int sessionMinutes)
    {
        string duration = sessionMinutes < 60
            ? $"{sessionMinutes}m"
            : $"{sessionMinutes / 60}h {sessionMinutes % 60}m";
        NotificationBanner.Enqueue($"Session ended — {gameTitle}", $"Played for {duration}");
    }

    public static void ShowDownloadNotification(string title, string body) => NotificationBanner.Enqueue(title, body);
    public static void ShowDeveloperNotification(string title, string body) => NotificationBanner.Enqueue(title, body);
    public static void ShowSaveSyncingNotification(string gameTitle) => NotificationBanner.Enqueue("Syncing saves…", gameTitle);
    public static void ShowSaveSyncResultNotification(string gameTitle, string result) => NotificationBanner.Enqueue($"Save Sync — {gameTitle}", result);
}
