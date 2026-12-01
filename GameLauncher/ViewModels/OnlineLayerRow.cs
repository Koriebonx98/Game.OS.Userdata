using CommunityToolkit.Mvvm.ComponentModel;

namespace GameLauncher.ViewModels
{
    /// <summary>One online layer (Steam, EOS, ...) with an on/off switch in a game's Online settings.</summary>
    public partial class OnlineLayerRow : ObservableObject
    {
        public string Id { get; }
        public string Label { get; }
        [ObservableProperty] private bool _on;

        public OnlineLayerRow(string id, bool on)
        {
            Id = id; _on = on;
            Label = id switch
            {
                "steam" => "Steam", "eos" => "Epic Online Services", "party" => "Party", "pfmp" => "PlayFab Multiplayer",
                "playfab" => "PlayFab", "galaxy" => "GOG Galaxy", "photon" => "Photon", "ugs" => "Unity Gaming Services",
                "rallyhere" => "RallyHere", "vivox" => "Vivox voice", "xboxlive" => "Xbox Live", "xgameui" => "Xbox game UI",
                "invite" => "Invites", "padblock" => "Controller blocking", "present" => "Present hook", "ipfwd" => "IP forwarding",
                "vlan" => "Virtual LAN", "swap" => "Save swap", "dns" => "DNS", _ => id,
            };
        }
    }
}
