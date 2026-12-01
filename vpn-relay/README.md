# Game.OS virtual network relay

UDP rendezvous + relay for the Game.OS virtual LAN (used by LFG/groups). Needs a host with a public UDP port
(a VPS; HTTP-only hosts such as Railway cannot run it).

```
VPN_SECRET=<random string> VPN_PORT=26501 node server.js
```

Backend env vars (same `VPN_SECRET`): `VPN_SECRET`, `VPN_RELAY_HOST` (public hostname/IP of this relay), `VPN_RELAY_PORT` (default 26501).
Without them, the launcher attempts a direct virtual LAN using friend-message invitations. Direct connections
depend on NAT hole punching and may fail, especially behind symmetric NAT; they do not have a relay fallback.
Rooms use the Game.OS virtual LAN and report an error if it cannot start. A hosted stream relay remains the
preferred watch-party path when configured; otherwise direct watch parties use the virtual LAN.

The launcher creates a temporary IP tunnel on each player's computer. Windows x64 release and build artifacts
include Wintun 0.14.1 and its license next to `GameLauncher.exe`; extract the complete package and run the
launcher with administrator rights. Source builds must provide the architecture-matching `wintun.dll` from
https://www.wintun.net next to the launcher; developers can run
`bash GameLauncher/bundle-wintun.sh <Windows x64 publish directory>` to bundle the verified DLL and license.
Linux requires `/dev/net/tun`, the `ip` utility and permission to create and configure an interface
(`CAP_NET_ADMIN`). macOS uses the built-in utun interface and requires permission to configure its address and
route. The interface and its route are removed on disconnect. The launcher reports setup failures; installing
or granting these permissions is not automatic.

Multiplayer and watch-party invitations are sent through friend messages; both parties need a launcher version
that supports these invitations. Sending a game invite creates a group room if necessary. After joining, the host
address replaces `$IP` (also `{IP}` or `$TempIP`) in that game's launch arguments or mod-client connect template.
The host can use the same placeholder for its own room address. For example, configure the Ghosts executable
with `-connect $IP`. Game launch arguments with these placeholders require a directly selected executable or
mod client, not a Steam/Epic launcher URL. Otherwise, join in the game or emulator manually. LAN discovery,
Yuzu-style room servers, and Ryujinx network modes depend on the emulator and game. For a Switch game in a
Game.OS virtual room, Play selects the Game.OS interface in Ryujinx's existing `Config.json` before launch;
open Ryujinx once first if that file does not exist. Select the appropriate LAN or ldn_mitm mode in Ryujinx and
the game yourself. A room address alone does not guarantee discovery, and IP-tunnel broadcast/multicast
compatibility with a particular game or emulator has not been verified on every platform.
During a running game, use the quick menu's Friends section to invite any friend to that room.
Disconnect stops the local tunnel and clears the launch address; it does not remove a member from the room.

Server mode starts the configured server file after the virtual adapter is created and expands its address
arguments using the host's virtual IP. Configure the game's server to listen on that IP or all interfaces;
the launcher cannot make a server bound only to localhost reachable to friends. Relay-less rooms are available
through friend invitations, not the public room list. Neither the direct nor relay tunnel encrypts game traffic;
use only with trusted players and do not send sensitive information through it. Public LFG hosting requires
the Game.OS backend and VPN relay; without them, create a group and invite friends instead.
