using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using GameLauncher.Models;

namespace GameLauncher.Services
{
    /// <summary>
    /// Shared swarm + LFG/group rooms. Every signed-in launcher heartbeats into the backend pool; a host
    /// publishes a room (game + platform) and joiners receive the host's temporary endpoint.
    /// </summary>
    /// <summary>How a Group/LFG/invite room connects its players.</summary>
    public static class LfgMode
    {
        /// <summary>Game.OS virtual LAN unless an existing LAN/VPN address is explicitly supplied.</summary>
        public const string Auto = "Auto";
        /// <summary>Run the game's server file over the Game.OS virtual LAN.</summary>
        public const string Server = "Server";
        /// <summary>Connect to the host's own LAN/VPN IP.</summary>
        public const string HostIp = "HostIp";
        /// <summary>No address: players join through the game's own online service (Steam, Online-Fix, its own launcher).</summary>
        public const string Crossplay = "Crossplay";
        /// <summary>Put everyone on a temporary Game.OS virtual LAN (like Radmin) for LAN-only games and emulators.</summary>
        public const string Lan = "Lan";

        public static readonly string[] All = { Auto, Server, HostIp, Crossplay, Lan };

        public static string Normalize(string? mode) =>
            All.FirstOrDefault(m => string.Equals(m, mode, StringComparison.OrdinalIgnoreCase)) ?? Auto;

        public static string Label(string? mode) => Normalize(mode) switch
        {
            Server => "Game server (server file + virtual LAN)",
            HostIp => "Host IP (LAN / VPN)",
            Crossplay => "Crossplay (Steam / Online-Fix / own launcher)",
            Lan => "Virtual LAN (like Radmin)",
            _ => "Automatic (Game.OS virtual LAN)",
        };

        public static string FromLabel(string? label) =>
            All.FirstOrDefault(m => Label(m) == label) ?? Auto;
    }

    public sealed class LfgService : IDisposable
    {
        public const int DefaultPort = 26500;
        private readonly GameOsClient _client;
        private Timer? _roomTimer;
        private readonly VirtualNetworkService _vpn = new();
        private bool _virtualRoom;

        /// <summary>Last connection result shown to the host.</summary>
        public string ConnectionInfo { get; private set; } = "";
        private string _vpnFallbackReason = "";

        public LfgService(GameOsClient client) => _client = client;

        public string? HostedRoomId { get; private set; }
        public string HostedGame { get; private set; } = "";
        public string HostedPlatform { get; private set; } = "";
        /// <summary>Temporary address friends use to reach this host (virtual LAN IP, or the chosen LAN/VPN address).</summary>
        public string HostedAddress { get; private set; } = "";
        /// <summary>Result of starting the game's dedicated server for the hosted room, if one is configured.</summary>
        public string ServerStatus { get; private set; } = "";
        /// <summary>True while hosting or joined to a crossplay room (no address; the game's own online service connects players).</summary>
        public bool InCrossplayRoom { get; private set; }
        public string JoinedEndpoint { get; private set; } = "";
        public string JoinedGame { get; private set; } = "";
        public string JoinedPlatform { get; private set; } = "";
        public bool IsHosting => HostedRoomId != null;
        public bool IsAvailable => _client.SupportsSwarm;

        /// <summary>Joins the shared pool; safe to call repeatedly.</summary>
        public async Task JoinSwarmAsync()
        {
            if (!IsAvailable) return;
            try { await _client.SwarmHeartbeatAsync().ConfigureAwait(false); } catch { /* best-effort */ }
        }

        /// <summary>Best address friends can reach this PC on: Radmin/VPN (26.x) first, then private LAN.</summary>
        public static string ResolveHostEndpoint(int port = DefaultPort)
        {
            var ips = new List<string>();
            try
            {
                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up || ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    foreach (var ua in ni.GetIPProperties().UnicastAddresses)
                        if (ua.Address.AddressFamily == AddressFamily.InterNetwork) ips.Add(ua.Address.ToString());
                }
            }
            catch { /* best-effort */ }
            string ip = ips.FirstOrDefault(i => i.StartsWith("26.")) ?? ips.FirstOrDefault(i => !i.StartsWith("169.254.")) ?? "127.0.0.1";
            return $"{ip}:{port}";
        }

        public async Task<List<LfgRoom>> ListAsync(string game, string platform)
        {
            if (!IsAvailable) return new();
            return await _client.ListLfgAsync(game, platform).ConfigureAwait(false);
        }

        /// <summary>Publishes an LFG/group room for the game and keeps it alive until <see cref="StopHosting"/>.</summary>
        public async Task HostAsync(string game, string platform, bool group, int maxPlayers = 4, string? hostAddress = null,
            string mode = LfgMode.Auto)
        {
            mode = LfgMode.Normalize(mode);
            StopHosting();
            _vpnFallbackReason = "";
            if (mode == LfgMode.Server)
            {
                var mc = GameSettingsService.Load(game).ModClient;
                if (mc == null || string.IsNullOrWhiteSpace(mc.ServerFile))
                    throw new InvalidOperationException("Set a server file (.bat/.ps1/.exe) in Game Settings first.");
                if (!System.IO.File.Exists(mc.ServerFile))
                    throw new InvalidOperationException("Server file not found: " + mc.ServerFile);
            }
            if (mode == LfgMode.Crossplay)
            {
                if (!_client.IsBackendMode) throw new InvalidOperationException("Crossplay rooms need the Game.OS backend (set GAMEOS_BACKEND_URL or gameos-backend.url and sign in).");
                var cid = await _client.CreateLfgAsync(game, platform, group ? "group" : "lfg", "", maxPlayers, default, mode: "crossplay")
                    .ConfigureAwait(false);
                HostedRoomId = cid; HostedGame = game; HostedPlatform = platform; HostedAddress = "";
                InCrossplayRoom = true;
                ConnectionInfo = "Crossplay room — everyone launches via Steam, Online-Fix or the game's own launcher and joins through its matchmaking";
                StartRoomTimer();
                return;
            }
            if (mode is LfgMode.Lan or LfgMode.Server or LfgMode.Auto)
            {
                if (await TryHostOverVirtualNetworkAsync(game, platform, group, maxPlayers, mode).ConfigureAwait(false))
                {
                    try { StartHostedServer(mode); }
                    catch { StopHosting(stopServer: false); throw; }
                    return;
                }
                // Auto may still use a manually entered LAN/VPN address when the virtual adapter can't start.
                if (mode != LfgMode.Auto || string.IsNullOrWhiteSpace(hostAddress))
                    throw new InvalidOperationException("Virtual LAN unavailable: " + _vpnFallbackReason);
            }
            string id;
            var endpoint = string.IsNullOrWhiteSpace(hostAddress) ? ResolveHostEndpoint() : hostAddress.Trim() + ":" + DefaultPort;
            if (!IPEndPoint.TryParse(endpoint, out var address)
                || address.AddressFamily != AddressFamily.InterNetwork || IPAddress.IsLoopback(address.Address))
                throw new InvalidOperationException("Enter a valid local LAN/VPN IPv4 address.");
            bool localAddress = NetworkInterface.GetAllNetworkInterfaces()
                .Where(ni => ni.OperationalStatus == OperationalStatus.Up)
                .SelectMany(ni => ni.GetIPProperties().UnicastAddresses)
                .Any(ua => ua.Address.Equals(address.Address));
            if (!localAddress) throw new InvalidOperationException("The selected address is not assigned to an active network adapter.");
            ConnectionInfo = "Room is live. Everyone must be on the same LAN/VPN; configure the game's own port separately if needed";
            if (!string.IsNullOrEmpty(_vpnFallbackReason))
                ConnectionInfo += $". Game.OS VPN unavailable: {_vpnFallbackReason}";
            id = await _client.CreateLfgAsync(game, platform, group ? "group" : "lfg", address.Address.ToString(), maxPlayers)
                .ConfigureAwait(false);
            HostedRoomId = id;
            HostedGame = game;
            HostedPlatform = platform;
            HostedAddress = address.Address.ToString();
            StartHostedServer(mode);
            StartRoomTimer();
        }

        private void StartHostedServer(string mode)
        {
            ServerStatus = "";
            bool started = GameServerService.TryStart(HostedGame, HostedAddress, out var msg, force: mode == LfgMode.Server);
            if (!started && mode == LfgMode.Server)
                throw new InvalidOperationException(string.IsNullOrEmpty(msg) ? "Dedicated server did not start." : msg);
            ServerStatus = msg;
            if (ServerStatus.Length > 0) ConnectionInfo += ". " + ServerStatus;
        }

        private void StartRoomTimer()
        {
            if (_p2pRoom) return;
            _roomTimer = new Timer(_ =>
            {
                var rid = HostedRoomId;
                if (rid == null) return;
                Task.Run(async () =>
                {
                    try { await _client.LfgHeartbeatAsync(rid).ConfigureAwait(false); } catch { }
                });
            }, null, TimeSpan.FromSeconds(60), TimeSpan.FromSeconds(60));
        }

        /// <summary>Creates a room on the Game.OS virtual LAN; this PC hosts at 10.77.N.1.</summary>
        private async Task<bool> TryHostOverVirtualNetworkAsync(string game, string platform, bool group, int maxPlayers, string mode)
        {
            if (!VirtualNetworkService.IsSupported)
            {
                _vpnFallbackReason = VirtualNetworkService.UnavailableReason;
                return false;
            }
            if (!_client.IsBackendMode) return TryHostP2p(game, platform, maxPlayers, mode);
            string? id = null;
            try
            {
                id = await _client.CreateLfgAsync(game, platform, group ? "group" : "lfg", "", maxPlayers, default, vpn: true)
                    .ConfigureAwait(false);
                var session = await _client.GetVpnSessionAsync(id).ConfigureAwait(false);
                if (!_vpn.Start(session)) throw new InvalidOperationException(_vpn.Status);
                HostedRoomId = id;
                HostedGame = game;
                HostedPlatform = platform;
                _virtualRoom = true;
                ConnectionInfo = "Game.OS virtual network — private room connected";
                HostedAddress = session.Ip;
                StartRoomTimer();
                return true;
            }
            catch (Exception ex)
            {
                if (id != null) { try { await _client.CloseLfgAsync(id).ConfigureAwait(false); } catch { } }
                _vpnFallbackReason = ex.Message;
                _vpn.Stop();
                // No relay available: connect friends directly instead.
                return TryHostP2p(game, platform, maxPlayers, mode);
            }
        }

        // ── Serverless virtual LAN: invites (friend messages) carry the connection, like mod sharing ──
        private bool _p2pRoom;
        private int _p2pSubnet, _p2pNextVip, _p2pMax;
        public bool IsP2pRoom => _p2pRoom;

        private bool TryHostP2p(string game, string platform, int maxPlayers, string mode)
        {
            try
            {
                int subnet = Random.Shared.Next(1, 255);
                if (!_vpn.Start(new BackendApiService.VpnSession { Subnet = subnet, Vip = 1, Ip = $"10.77.{subnet}.1" }))
                    throw new InvalidOperationException(_vpn.Status);
                _p2pRoom = true; _p2pSubnet = subnet; _p2pNextVip = 2; _p2pMax = Math.Clamp(maxPlayers, 2, 64);
                _virtualRoom = true;
                HostedRoomId = Guid.NewGuid().ToString("N")[..16];
                HostedGame = game; HostedPlatform = platform; HostedAddress = $"10.77.{subnet}.1";
                ConnectionInfo = "Game.OS virtual network — direct room; friends connect automatically when they accept your invite";
                return true;
            }
            catch (Exception ex)
            {
                _vpnFallbackReason = ex.Message;
                _p2pRoom = false;
                _vpn.Stop();
                return false;
            }
        }

        /// <summary>Adds the room details to an invite so accepting it connects the guest. No-op for backend rooms.</summary>
        public void PrepareInvite(GameInvite invite)
        {
            if (!_p2pRoom || HostedRoomId == null) return;
            if (_p2pNextVip - 1 >= _p2pMax) throw new InvalidOperationException("Room is full.");
            invite.RoomId = HostedRoomId;
            invite.LanSubnet = _p2pSubnet;
            invite.LanVip = _p2pNextVip++;
            invite.LanHostEp = _vpn.PublicEndpoint;
        }

        /// <summary>Waits for the friend's accept response and wires their endpoint into the room's virtual LAN.</summary>
        public void WatchAcceptance(string friend, string inviteId, int? vip)
        {
            if (!_p2pRoom || vip == null) return;
            var roomId = HostedRoomId;
            _ = Task.Run(async () =>
            {
                var end = DateTime.UtcNow.AddMinutes(10);
                while (DateTime.UtcNow < end && HostedRoomId == roomId)
                {
                    try
                    {
                        var (resp, ep) = await _client.GetInviteAcceptanceAsync(friend, inviteId).ConfigureAwait(false);
                        if (resp == "declined") return;
                        if (resp == "accepted" && IPEndPoint.TryParse(ep ?? "", out var e) && e.AddressFamily == AddressFamily.InterNetwork)
                        { _vpn.AddPeer(vip.Value, e); return; }
                    }
                    catch { /* retry */ }
                    await Task.Delay(4000).ConfigureAwait(false);
                }
            });
        }

        /// <summary>Joins a peer-to-peer room from an invite; returns this PC's public endpoint to send back with the accept response.</summary>
        public Task<string> JoinP2pAsync(GameInvite invite)
        {
            if (IsHosting) throw new InvalidOperationException("Close your hosted room before joining another room.");
            if (!VirtualNetworkService.IsSupported)
                throw new InvalidOperationException(VirtualNetworkService.UnavailableReason);
            int subnet = invite.LanSubnet ?? 0, vip = invite.LanVip ?? 0;
            if (subnet is < 1 or > 254 || vip is < 2 or > 254
                || !IPEndPoint.TryParse(invite.LanHostEp ?? "", out var hostEp) || hostEp.AddressFamily != AddressFamily.InterNetwork)
                throw new InvalidOperationException("The invite has invalid room details.");
            Disconnect();
            if (!_vpn.Start(new BackendApiService.VpnSession { Subnet = subnet, Vip = vip, Ip = $"10.77.{subnet}.{vip}" }))
                throw new InvalidOperationException(_vpn.Status);
            _vpn.AddPeer(1, hostEp);
            _virtualRoom = true;
            JoinedEndpoint = $"10.77.{subnet}.1";
            JoinedGame = invite.GameName;
            JoinedPlatform = invite.Platform;
            ConnectionInfo = "Game.OS virtual network — connecting directly to the host";
            return Task.FromResult(_vpn.PublicEndpoint ?? "");
        }

        public async Task<bool> WaitForDirectHostAsync(TimeSpan timeout)
        {
            var until = DateTime.UtcNow + timeout;
            while (_vpn.IsRunning && DateTime.UtcNow < until)
            {
                if (_vpn.IsPeerDirect(1)) return true;
                await Task.Delay(500).ConfigureAwait(false);
            }
            return _vpn.IsPeerDirect(1);
        }

        /// <summary>Network interface id of the Game.OS virtual LAN adapter while connected to a VPN room, else null.</summary>
        public string? VirtualLanInterfaceId => !_vpn.IsRunning ? null
            : NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(n => n.Name == _vpn.InterfaceName)?.Id;

        public bool IsVirtualLanFor(string game, string platform)
        {
            if (!_virtualRoom) return false;
            string roomGame = IsHosting ? HostedGame : JoinedGame;
            string roomPlatform = IsHosting ? HostedPlatform : JoinedPlatform;
            return string.Equals(PlatformHelper.NormalizeTitleForComparison(roomGame),
                    PlatformHelper.NormalizeTitleForComparison(game), StringComparison.Ordinal)
                && string.Equals(PlatformHelper.NormalizePlatform(roomPlatform),
                    PlatformHelper.NormalizePlatform(platform), StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>Temporary virtual LAN address of the current room (host's IP for guests, own IP for the host) used for "$IP"; empty outside a virtual room.</summary>
        public string RoomAddress => !_virtualRoom ? ""
            : !string.IsNullOrEmpty(JoinedEndpoint) ? JoinedEndpoint : IsHosting ? HostedAddress : "";

        /// <summary>Rooms always use the virtual LAN; a configured dedicated server file switches to server mode.</summary>
        public static string DefaultMode(string game)
        {
            var mc = GameSettingsService.Load(game).ModClient;
            return mc != null && !string.IsNullOrWhiteSpace(mc.ServerFile) ? LfgMode.Server : LfgMode.Auto;
        }

        public string VpnStatus => _vpn.IsRunning ? $"{_vpn.Status} · {_vpn.PeerSummary()}" : "";

        public void StopHosting() => StopHosting(stopServer: true);

        private void StopHosting(bool stopServer)
        {
            Disconnect();
            _roomTimer?.Dispose();
            _roomTimer = null;
            var id = HostedRoomId;
            bool wasP2p = _p2pRoom;
            if (id != null && stopServer) GameServerService.Stop(HostedGame);
            HostedRoomId = null;
            _p2pRoom = false;
            InCrossplayRoom = false;
            HostedGame = HostedPlatform = HostedAddress = ServerStatus = "";
            if (id != null && !wasP2p)
                Task.Run(async () => { try { await _client.CloseLfgAsync(id).ConfigureAwait(false); } catch { } });
        }

        public void Disconnect()
        {
            _vpn.Stop();
            _virtualRoom = false;
            InCrossplayRoom = false;
            JoinedEndpoint = JoinedGame = JoinedPlatform = "";
        }

        /// <summary>Joins a room and saves the host's endpoint as a hidden temporary address; returns the host name.</summary>
        public async Task<string> JoinAsync(LfgRoom room)
        {
            if (IsHosting) throw new InvalidOperationException("Close your hosted room before joining another room.");
            var res = await _client.JoinLfgAsync(room.RoomId).ConfigureAwait(false);
            string host = string.IsNullOrEmpty(res.Host) ? room.Host : res.Host;
            if (!string.Equals(host, room.Host, StringComparison.OrdinalIgnoreCase)
                || !string.Equals(res.Game, room.Game, StringComparison.OrdinalIgnoreCase)
                || !string.Equals(res.Platform, room.Platform, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("The room details do not match the invitation.");
            if (!res.Crossplay && !RoomConnectionService.IsValidEndpoint(res.Endpoint))
                throw new InvalidOperationException("The room returned an invalid host address.");
            _vpn.Stop();
            _virtualRoom = false;
            JoinedEndpoint = JoinedGame = JoinedPlatform = "";
            if (res.Vpn)
            {
                var session = await _client.GetVpnSessionAsync(room.RoomId).ConfigureAwait(false);
                if (!_vpn.Start(session)) throw new InvalidOperationException(_vpn.Status);
                _virtualRoom = true;
                ConnectionInfo = "Game.OS virtual network — private room connected";
            }
            // Room addresses are temporary and never shown or stored; drop any entry saved by older versions.
            var saved = FriendIpService.Load(host);
            if (saved.Any(e => e.Label == TempLabel))
                FriendIpService.Save(host, saved.Where(e => e.Label != TempLabel).ToList());
            InCrossplayRoom = res.Crossplay;
            JoinedEndpoint = res.Endpoint;
            JoinedGame = res.Game;
            JoinedPlatform = res.Platform;
            if (res.Crossplay) ConnectionInfo = "Crossplay room — launch the game normally and join the host through its own online service";
            else if (!res.Vpn) ConnectionInfo = "Use the same LAN/VPN as the host";
            return host;
        }

        public const string TempLabel = "Temp room";

        public void Dispose() { StopHosting(); _vpn.Dispose(); }
    }
}
