# Game OS Features

The single list of everything Game OS can do. **Every PR that adds or changes a feature must update this file** (see the PR template checklist). The GitHub Wiki is generated from this file automatically, so edit it here and not in the wiki.

Legend: ✅ shipped · 🧪 shipped, not yet verified on Windows · 🛠 planned

## Launcher shell
- ✅ Console-style dashboards: Game OS, PS5, PS6, Xbox 360 (OG / Kinetic), Xbox One, Wii, Switch, Steam Big Picture
- ✅ Full gamepad and keyboard navigation (D-pad/sticks, A/B/X/Y, LB/RB to switch tabs)
- ✅ On-screen keyboard (Default / PS5 / Xbox One styles)
- ✅ Quick Menu overlay (Guide button) in several themes; Steam Big Picture is the default for new settings
- 🧪 Game OS notification banners work without the Windows shell (exclusive-fullscreen games may hide desktop overlays)
- ✅ Start button on a game opens a small game menu: Play, Game info, Game settings, Mods, Groups & LFG, Report a problem (incl. confirm the Steam App ID, which also adds missing games to the Games DB); missing-achievements reports can open Exophase in the built-in browser so you pick the game page yourself 🧪
- ✅ Intro video and login screens (Default / Xbox themes)

## Settings
- ✅ Console-style settings: category list on the left, big rows, controller-friendly toggles and combos
- ✅ Theme sets (Game OS, PS5, PS6, Xbox 360, Xbox One, Switch, Wii, Steam BPM) that set every theme at once, plus pick & mix 🧪
- ✅ App Preferences split into tabs: Updates, Streaming, Startup & files, Games & installs 🧪
- ✅ Built-in file/folder explorer that works with a pad for Settings, game files and local media 🧪
- 🧪 Navigation sounds (move / select / back) with selectable sound packs (Settings → Design → Sounds); packs are auto-discovered from `Sounds/<Pack>/` folders, so new ones ship with a release without code changes
- 🧪 Xbox One Settings theme with controller navigation; physical-controller and Windows shell-mode checks remain
- 🛠 Remaining sections split into pages (Account, Design, Downloads, Media, Developer, Controller)

## First-run setup
- ✅ Welcome, disclosure, theme, emulators, ready (5 steps, pad friendly) 🧪

## Library and games
- ✅ PC, Steam and ROM libraries with covers, filters and fast, debounced search
- ✅ Game info page: playtime, achievements, reviews, compatibility votes, trailers, and controller-friendly cover/trailer pickers for metadata reports
- 🧪 Choosing a reported cover or using Change cover saves a per-account, per-device cover link without requiring a report
- ✅ Game OS metadata takes priority, with Steam fallbacks and an hourly job to fill missing database images, descriptions, trailers and achievements
- ✅ Per-game settings, mods, repacks and uninstall for PC games
- ✅ Save data backup and sync

## Emulators
- ✅ Emulator detection, per-emulator Configure panel and "..." settings button
- ✅ Switch automation (Ryujinx / Yuzu forks): LAN mode written to the emulator config 🧪
- ✅ Online settings for non-PC (ROM) games: LAN toggle, LFG shortcut, emulator config 🧪

## Online and multiplayer
- ✅ Game OS virtual LAN: games that don't use a connect command still find each other (like Radmin VPN)
- ✅ LFG and groups use the virtual LAN address
- ✅ PeerParty helper (Rust) for games that need extra help: other services, official servers, relay-free play
- ✅ Split screen (2–4 players) with per-profile saves
- ✅ Relay controllers and guest controllers
- ✅ Watch parties

## Controllers
- ✅ Visual, controller-friendly per-game button mapper (button → keyboard action, press/hold slots, action picker)
- ✅ Virtual Xbox pad remap: set a button's Press action to `Pad:B` and the game sees an Xbox pad with your layout (needs the online helper, XInput games only) 🧪
- ✅ Controller profiles window: Default and Steam Gamepad themes, per-controller profile assignment, Steam controller config scan/import/download 🧪
- ✅ Achievements from Steam client stats and Nemirtingas Epic emulator, alongside Goldberg/scene emulators 🧪
- ✅ Exophase sync reads the page through a hidden built-in browser 🧪
- ✅ Notification sound (`notify.wav` per sound pack)

## Streaming and capture
- ✅ Free broadcast through a Cloudflare tunnel, viewable on the website and iOS web app
- ✅ Screen recording with automatic ffmpeg download and zip fallback 🧪
- ✅ Friend profile shows a "LIVE — Watch Stream" banner above Games / Activity / Wishlist 🧪 (needs backend and site redeploy)

## Social and accounts
- ✅ Friends, inbox, profiles, activity, wishlist
- ✅ Accounts stored in the private data repo; site works in backend mode

## Website and web app
- ✅ Game catalogue, profiles, friends, inbox, watch pages
- ✅ Installable PWA (iOS web app)

## Updates and releases
- ✅ In-app updater (GameOS.Updater); releases built by the `release-launcher.yml` workflow
