using System;
using System.Diagnostics;
using System.IO;

namespace GameLauncher.Services
{
    /// <summary>Starts the bundled PeerParty (Windows) as a fallback for games the Game.OS virtual LAN cannot connect.</summary>
    public static class PeerPartyService
    {
        public static string ExePath => Path.Combine(AppContext.BaseDirectory, "PeerParty", "peerparty.exe");

        public static bool IsAvailable => OperatingSystem.IsWindows() && File.Exists(ExePath);

        public static bool TryLaunch(out string message)
        {
            message = "";
            if (!IsAvailable)
            {
                message = OperatingSystem.IsWindows() ? "PeerParty is not bundled with this build." : "PeerParty only supports Windows.";
                return false;
            }
            try
            {
                if (Process.GetProcessesByName("peerparty").Length > 0) { message = "PeerParty is already running."; return true; }
                Process.Start(new ProcessStartInfo(ExePath) { UseShellExecute = true, WorkingDirectory = Path.GetDirectoryName(ExePath)! });
                message = "PeerParty started — share the same session with your friends.";
                return true;
            }
            catch (Exception ex)
            {
                message = "Could not start PeerParty: " + ex.Message;
                DevLogService.Log("[PeerParty] " + message);
                return false;
            }
        }
    }
}
