# Aeronix Antivirus 5 (Rust)

A full rewrite of Aeronix Antivirus 4.4 in Rust, with a Slint UI. It keeps the 4.x data format
(settings, signatures, quarantine and its key in `C:\ProgramData\AeronixAntivirus`), so an
upgrade keeps everything.

## Layout

| Path | What it is |
|---|---|
| `crates/aeronix-core` | Engine: scanner, heuristics, Authenticode, quarantine vault, real-time monitors, firewall, hosts blocking, processes, services, startup, security checkup, browser extensions, signed updates, installer |
| `crates/aeronix-app` | The `aeronix.exe` program: main window, tray, Windows service, setup and uninstall wizards (`ui/*.slint`) |
| `crates/aeronix-browser` | `AeronixBrowser.exe`: Aeronix Browser, the private browser installed with Aeronix (`ui/*.html`) |
| `crates/feedtool` | `FeedTool.exe`: makes the signing key and signs signature feeds |

## Build

Requirements: Rust (MSVC toolchain, from https://rustup.rs) and Visual Studio Build Tools with "Desktop development with C++".

```powershell
.\build.ps1
```

`build.ps1` runs the tests, builds the release and puts these in `dist\`:

- `Aeronix Antivirus.exe`: the program
- `AeronixSetup.exe`: the same binary. It opens the setup wizard because its name contains "setup"
- `FeedTool.exe`: the signature feed tool
- `AeronixBrowser.exe`: Aeronix Browser, for testing on its own. The setup program already carries it

The programs include the Microsoft C runtime (`.cargo/config.toml`), so they run on PCs without the Visual C++ Redistributable. They are not code-signed, so Windows SmartScreen shows "Windows protected your PC" on first run: click **More info**, then **Run anyway**. A code-signing certificate removes this warning.

In VS Code, open the `aeronix-rs` folder, install the recommended extensions, then use
**Terminal > Run Task**. The tasks cover building, testing, the release build and the previews.

### Preview without admin

Debug builds run without elevation and accept `--data-dir=<folder>`, so you can try the UI without touching ProgramData:

```powershell
cargo run -p aeronix-app -- --data-dir=target\preview-data
cargo run -p aeronix-app -- --setup --data-dir=target\preview-data
cargo run -p aeronix-app -- --uninstall --data-dir=target\preview-data
```

Release builds ask for administrator rights at launch (a UAC prompt, except for `--tray`) and ignore `--data-dir`.

## Command line

| Argument | Effect |
|---|---|
| *(none)* | Open the main window |
| `--background` | Start in the tray (used by the startup task) |
| `--tray` | Sign-in launcher run from the Run key, so Aeronix shows under Task Manager > Startup apps. It starts the elevated startup task and exits |
| `--toast <link>` | A click on a notification button (`aeronix:block/<site>`), handed to the running window |
| `--setup` | Setup wizard |
| `--uninstall [--quiet]` | Uninstall wizard; `--quiet` removes everything without asking |
| `--service` | Entry point for the Windows service (`AeronixAntivirusSvc`) |

## Phishing-site list

Aeronix and Aeronix Browser download the public [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) list of active phishing domains (MIT licence) once a day, directly from the project. No Aeronix server is needed. A listed site causes a warning the user can overrule. Turn it off with **Threat updates** in Aeronix, or **Update the phishing-site list** in the browser.

## Malware signatures

The program ships with only the EICAR test signature. For your own PC you can download a SHA-256 list from [MalwareBazaar](https://bazaar.abuse.ch/) with a free abuse.ch account, unzip it and use **Import signatures** in Settings. The [abuse.ch terms](https://abuse.ch/terms-of-use/) limit free use to not-for-profit purposes, so do not publish those hashes to other people in your feed without written permission.

## Signed signature updates

```powershell
FeedTool.exe keygen C:\keys                         # private.xml + public.xml
FeedTool.exe sign C:\keys\private.xml signatures.txt 2026.12.07
FeedTool.exe verify C:\keys\public.xml signatures.txt
```

Paste the contents of `public.xml` into `crates/aeronix-core/update_public_key.xml` and rebuild.
Until you do, the app refuses every feed. Never commit or ship `private.xml`.

## Signature features

Protections built into Aeronix itself, on the Protection page:

- **Lockdown:** one click cuts the PC off every network. Aeronix adds block rules for all inbound and outbound traffic (block rules win over every allow rule) and sets the firewall policy to block everything. Releasing it restores the previous policy. A red LOCKDOWN badge shows while it is on, and the uninstaller releases it.
- **Chain Breaker** (on by default): when Word, Excel, PowerPoint, Outlook or a PDF reader starts PowerShell, cmd, a script host, mshta, regsvr32, certutil or another common attack tool, Aeronix ends that process and logs an alert.
- **Shadow Guard** (on by default): ends any attempt to delete shadow copies, the Windows backup catalog or Windows recovery (`vssadmin delete shadows`, `wmic shadowcopy delete`, `wbadmin delete`, `bcdedit ... recoveryenabled no`), including PowerShell hidden with `-EncodedCommand`. Ransomware does this right before encrypting.
- **Rewind:** a daily snapshot of the system drive (Volume Shadow Copy), plus an emergency snapshot the moment ransomware behaviour is seen. From the Quarantine page you can bring back any file or folder from a snapshot. Restored copies are saved next to the current ones, so nothing is overwritten.
- **Site Watch:** watches the sites this PC looks up. When one is on the dangerous-site list, or looks like phishing (a brand name on a domain the brand does not own, look-alike letters, a scam-prone ending with words like "login" or "gift"), a Windows notification explains why and offers **Block site** or **Allow**. It can be turned off.
- **Live Sweep:** scans the program file of every running process right now.

Chain Breaker and Shadow Guard get instant process-start events from Windows (WMI, which needs admin rights). Without admin rights they check for new processes four times a second.

"You're protected" appears only after a quick or full scan has run to the end. After 14 days without a complete scan, the status asks for a new one.

## Scanning

- Scans spread over several worker threads (one per CPU core, minus one, up to 8) at below-normal priority, so the PC stays usable.
- Files already found clean are remembered by path, size and last-write time, so the next scan skips them. Any change to a file, or new signatures, makes it get checked again. Real-time protection never skips files.
- Up to three scans can run at once (for example a folder scan during a full scan), each with its own progress and Stop button.
- Real-time protection checks new files with a pool of four workers.

## Web protection

- Blocking uses the Windows hosts file. A blocked site also gets its www, m, mobile, app and web addresses blocked.
- Any new address of a blocked site, or of a tracker network, is blocked the moment it shows up in the DNS cache.
- Tracker blocking covers about 90 tracker and ad addresses.
- **Import threat list** accepts hosts-file lists or one domain per line. The signed signature feed can also carry `site <domain> <category>` lines.
- **Test blocking** looks up blocked names the way programs do and reports any that still get through.
- Browsers with their own Secure DNS hide lookups from Site Watch. The **Fix** button sets their `DnsOverHttpsMode` policy to off, so lookups go through Windows. Encrypted DNS set in Windows keeps working, and the uninstaller removes the policy.

## Aeronix Browser

A private, secure browser that works with or without Aeronix Antivirus. Two ways to get it:

- **`AeronixBrowserSetup.exe`** (its own installer): installs the browser for the current user, with no administrator rights, in `%LOCALAPPDATA%\Programs\Aeronix Browser`, with Start menu and optional desktop shortcuts and an entry in Windows Settings, Apps. Tick **Also install Aeronix Antivirus** to run the Aeronix Antivirus setup too (Windows asks for administrator approval); the browser then installs with it. If that setup is cancelled, the browser is installed on its own. The setup wizard looks and works like the antivirus one. The file carries both programs, so it is about 40 MB. Uninstall in Windows Settings, Apps opens an uninstall wizard that lets you keep or delete your data. `--quiet` runs either program without a window (the uninstaller then keeps your data).
- **`AeronixSetup.exe`** (Aeronix Antivirus): also installs `AeronixBrowser.exe` next to Aeronix. The Web protection page has an **Open browser** button.

Without Aeronix Antivirus the browser still has Shields, HTTPS upgrades and its own phishing checks. With it, Site Watch also uses the dangerous-site list and the sites you blocked.

The interface, tabs, Shields, HTTPS upgrades and Site Watch checks are Aeronix's own code. Pages are drawn by the Microsoft Edge WebView2 engine (Chromium), which Windows keeps patched. Brave takes the same approach with Chromium: a new web engine written from scratch would be far less safe than one with Chromium's security team behind it.

- **Shields:** network-level ad and tracker blocking with **EasyList** and **EasyPrivacy**, matched by Brave's open-source ad-block engine, on top of Aeronix's own list of about 260 networks and Edge tracking prevention. Requests and ad frames are stopped before they leave the PC, empty ad boxes are hidden, and YouTube video ads are skipped (YouTube changes often, so this part can fall behind). The lists are downloaded from easylist.to and refreshed daily; until the first download only the built-in list is used. Shields can be turned off per site.
- **Pop-up ads:** on every site, a page may open another site only for a link you click, or to sign in, pay or share. Anything else is stopped, with **Open it anyway** in the address bar. Sites that open their own pages in new windows still can.
- **Redirect Guard:** stops a page from sending your tab to advertising: to ad networks and listed ad addresses, to addresses that look like ad tracking, or right after it opened a window. A site seen using a redirect network, or one you choose, is *guarded*: nothing leaves it (redirect, server redirect or pop-up) without your say. A chip in the address bar shows what was stopped, with **Open it anyway** and **Allow pop-ups and redirects here**. Addresses you type, bookmarks and back/forward are never held.
- **Click-trap remover:** deletes invisible full-screen layers that turn any click into an ad, while leaving menus, dialogs, upload areas and games alone. It is a set of rules, not a guarantee: turn Shields off for a site if something there stops responding.
- **Gaming mode** (gamepad button, Ctrl+Shift+G or the main menu): limits what the browser takes from a game, with an animation when it switches and a sidebar on the left. The new tab page reads **Aeronix Browser Gaming** while it is on. Pressing the grayed Gaming section in Settings asks whether to turn it on.
  - **Tab limit** (on by default): while the RAM or CPU limiter is on, only as many tabs open as they can carry. By memory: (limit in MB - 500) / 200. By processor, when under 100%: processor threads x share x 4. The smaller number counts, between 3 and 50 (the default 4 GB gives 17). These are rough planning figures, not a measurement of your pages. Settings, History and sidebar apps do not count, and tabs restored at startup are never dropped. Turn it off in the Limiters panel or Settings > Gaming.
  - **Sidebar:** a slim strip of icons in groups; the arrow at its top opens and closes the panel beside it. In **multitask** mode (the default) the page makes room for an open panel and you use both side by side; in **overlay** mode the panel floats over the page and closes when you click back on the page. In both, it stays open as you change, open or close tabs. Switch with the button in the panel's title row, the sidebar's right-click menu or Settings > Gaming. The arrow stays at the very top of the strip and History, Downloads, Settings and + at the very bottom. The app and tool icons between them stay together as one block that can sit at the top, middle or bottom. The icons come in small, medium (the default) or large: choose with +, the sidebar's right-click menu or Settings > Gaming.
  - **Apps in the sidebar:** it starts with Messenger, WhatsApp and Discord. Telegram, Facebook, Instagram, X, Twitch, YouTube, Spotify, TikTok, Reddit and Steam can be added by right-clicking the sidebar, with +, or in Settings > Gaming (locked while gaming mode is off). Up to 8 websites of your own can be added too: type an address or add the page you are on with +, or right-click an empty part of the sidebar. Right-click an app to open it in a tab, mute just that app, close it or remove it. A red number on an icon shows unread messages, for sites that put the count in their title, once the app has been opened. Each opens beside your page, with the same Shields and site checks as a tab, and keeps running until you close it, remove it or turn gaming mode off. Drag the panel edge to resize it; some sites need more width than others. The icons of the apps that come with the browser are drawn by it, so none of them is contacted until you open it. A website you add shows its own icon: it is taken from the page if that is the one you are on, otherwise fetched over HTTPS from the site itself (never through an icon service), and kept on this PC. A site that gives none shows a coloured globe until you open it.
  - **Sidebar tools:** limiters, tab list, cleaner (cache, cookies, history, download list: only what you tick), themes, notes (saved on this PC), screenshot of the page, pop out video, mini games, typing sounds, mute everything, history, downloads and settings.
  - **Themes:** twelve animated gaming backgrounds, plus your own picture, for new tabs while gaming mode is on. Tick several and each new tab shows the next one; tick none to keep your usual background. While gaming mode is on, **Customize** on the new tab page (and Settings > Appearance) offers these gaming backgrounds, and one click applies it.
  - **CPU limiter:** caps all of the browser together at a share of the processor (50% by default), using a Windows job object. Programs opened from the downloads list or the menu are not part of it. A very low cap also makes busy pages and the interface sluggish.
  - **RAM limiter** (4 GB by default): while the browser is over it, background tabs are put to sleep one at a time, longest unused first. Tabs playing sound are left alone, and the page in front is never shrunk, so a single heavy page can stay over the limit.
  - **Bandwidth limiter** (off by default): download and upload speed for each tab, including its embedded frames; background tabs get a quarter. It is per tab and per embedded site, not one total. Downloads share one limit and are held to it by pausing and resuming, so they arrive in bursts and a small file can finish early. It has not been tested on live calls (WebRTC) or WebSocket connections; assume they are not limited.
  - **Auto tune** (on by default): keeps the limiters from making video lag. While a video or music with sound plays, the processor limit is lifted (also while you are in a game), and the page playing it gets full network speed and is not put to sleep. While you are using the browser and it keeps running into the processor limit, the limit is raised in steps and lowered again once things are calm. Switch it off in the gaming sidebar or in Settings > Gaming to keep your limits exactly as set.
  - **Typing sounds:** a key sound while you type in a text box, only in gaming mode. Eight sounds made by Aeronix, with a volume control; the keyboard button on the sidebar turns them off. Pages report only that a key was typed, never which one. Text boxes inside a site's frames click too, and holding Backspace or Delete keeps clicking.
  - Also: live CPU, RAM and network graphs, the busiest tabs with sleep and close buttons, **Free memory now**, quick links, limits only while you are in another program, turning on by itself when a game takes the full screen, and muting background tabs.
- **Pop out video** (main menu or gaming sidebar): the video on the page moves into a small window that stays on top, so you can watch it while you play a game or use another tab. Choose it again to put it back. Some sites do not allow it, and a video inside another site's frame is not found.
- **Mini games** (main menu, gaming sidebar, the **Games** link on the new tab page, or `aeronix://arcade`): Snake, Block stack, Brick breaker, Paddle duel, Star defender, Mine finder, Merge tiles and Sky hopper. They need no internet and keep your best scores on this PC.
- **Animated new tab backgrounds:** northern lights, starfield, ocean waves, snowfall, fireflies, cherry blossom, deep sea and rainy night. They stop moving while you are in another program.
- **Tab memory:** rest the mouse on a tab to see its name, its site and the memory it uses.
- **New tab widgets:** weather with a moving picture of the sky (sun, night, clouds, fog, rain, snow, storm; type a city, or **Use my location**, which Windows asks you about first), a calendar with your country's public holidays and the latest news, with pictures, from sites you tick (BBC, Al Jazeera, NPR, The Guardian, The Verge, Ars Technica, BleepingComputer, IGN, PC Gamer, GameSpot, BBC Sport, ESPN). Hide all of them or only some with **Customize**. Holidays follow the city you pick, or the country you choose, and come from [Nager.Date](https://date.nager.at/). In Australia, Austria, Canada, Germany, New Zealand, Spain, Switzerland, the United Kingdom and the United States a city also gets its own state or region's days; anywhere else you can add your city's day (or a birthday) yourself, which stays on this PC. Nothing is contacted until you choose a city, a news site or a holiday country, and private tabs show no widgets. Weather comes from [Open-Meteo](https://open-meteo.com/), whose free service is for non-commercial use.
- **Look-alike addresses:** Site Watch also warns about misspelled copies of well-known sites, such as `rn` in place of `m` or `0` in place of `o`.
- **Unencrypted program downloads:** a program that arrived over plain `http://` is marked with a warning, even when the scan finds nothing.
- **HTTPS everywhere:** http:// addresses are upgraded. When a site has no secure version, a page asks before opening the insecure one.
- **Fingerprinting protection:** per-site, per-session noise in canvas, audio and WebGL readings, and fixed CPU and memory values.
- **Site Watch:** the same phishing checks as Aeronix, plus the dangerous-site list and the sites you blocked, shown as a full warning page before anything loads. Aeronix copies its lists to `%LOCALAPPDATA%\AeronixAntivirus\BrowserFeed` because the browser runs with normal rights.
- **Privacy:** Global Privacy Control (`Sec-GPC`), no hyperlink-auditing pings, WebRTC cannot leak your local IP address, history that stays on this PC and can be turned off, private tabs, optional clearing of all data at close, password saving off by default, and links cannot silently start other programs (`mailto:`, app links). Microsoft SmartScreen stays on for sites and downloads.
- **Window:** no title bar. Tabs sit in the top row next to the minimize, maximize and close buttons; drag the empty part of the row to move the window, double-click it to maximize. Tabs and bookmarks can be dragged to reorder. Drag a tab down, or out of the window, and let go to give it a window of its own (or right-click it > **Move to new window**). While you hold it outside the tab bar, a small copy of the tab (its name and a picture of the page) floats with the mouse. The page is loaded again there, so anything typed but not sent is lost and Back starts over; it keeps its zoom, mute and pin, and a private tab stays private. Dragging the only tab moves the window. To put a tab back, drag it onto the tab bar of another Aeronix window: a space opens where it will land and the tab drops into it (a private window takes private tabs only). As with any second window, its tabs are not restored the next time you start. **Tab groups:** right-click a tab > **Add tab to new group**, then name it. Click a group's label to collapse or expand it; right-click it for New tab in group, Rename, Colour, **Ungroup tabs** (the tabs stay) and **Delete group** (its tabs close; Ctrl+Shift+T brings them back). Drag a tab just after the label or between the group's tabs to add it, and away to take it out. Groups come back with **Continue where you left off**. A tab moved to another window leaves its group. Tabs can be pinned and muted, and tab, bookmark and tab-strip right-click menus are built in (bookmarks: open, new tab, private tab, edit, copy link, **Remove bookmark**).
- **Deep scan of a website's code:** press **Deep scan** on the safety card, or right-click a page and choose **Deep scan this page with Aeronix**. It reads the page and its scripts, without running them, for copied sign-in pages, passwords sent elsewhere, paste-a-command traps, fake virus warnings, hidden coin miners and disguised code. Scanning a link downloads it from that site. These are written rules, not an AI model: they can miss new tricks.
- **Cast** to a Google Cast TV or speaker on your Wi-Fi: the tab, the whole screen, or only the sound. It is sent live, so it follows what you do almost at once (a real TV needs to keep up; untick **Low delay** under Sources if it stutters, stays black or silent). While it plays there, this computer's speakers are muted. The sound is everything the computer is playing.
- **Tab menu:** besides the usual tab actions, an Aeronix section with a **Site safety check** (encryption, dangerous-site list, what Shields blocked), Shields on or off for that site, **Copy link without trackers**, and **Forget this site** (its cookies, stored data and history). Menus close on a click anywhere else.
- **Settings:** a full page (menu, then Settings, or Ctrl+,) with a left sidebar: Appearance (4 themes, accent colour, tab width and side panel width sliders, animations, home button, bookmarks bar), Shields, Privacy and security (WebRTC, clear on exit, camera, location and notification blocking), Search engine (plus a custom one), On startup (new tab, continue where you left off, or a page), Downloads folder, Bookmarks (import from Brave, Chrome or Edge), Performance (hardware acceleration, Memory Saver, smooth scrolling, dark mode for sites), Accessibility (default page zoom, 50% to 250%, for open and new web pages; Settings and History stay at 100%, and sidebar apps keep their own size), Shortcuts, Reset. Options that change Chromium's start-up flags show a **Restart now** banner.
- **Settings search:** a search box at the top of Settings finds any option by name, description or related words ("gpu", "dark", "cookies"). Press `/` to jump to it. More options: tab shape, close button, address bar style, toolbar buttons, new tab clock and background, pop-up blocking, autoplay blocking and turning off WebGL.
- **New tab page:** clock and greeting, and sites under the search box that you choose with **Customize**: your own list (starts empty; add, edit, remove, drag to reorder, up to 48), your bookmarks, recently visited, or none. The star button, tab menu and bookmark menu can add a page to your own list. "Recently visited" keeps up to 24 sites in `recent.json` only while it is chosen; private tabs are never listed.
- **Main menu** (three-line button): new tab, window, private tab and private window; Shields and Aeronix Antivirus; history and recently closed tabs; bookmarks; downloads; delete browsing data; zoom and full screen; print, find, save as PDF, screenshot, developer tools and help. A new window shares your settings and bookmarks; only the first window's tabs are restored next time.
- **Address bar suggestions:** typing lists matching sites and pages from your history, bookmarks and quick access sites, plus well-known sites by their short names (`yt` is youtube.com, `fb` is facebook.com, `gh` is github.com). The highlighted row is what Enter opens; arrows or Tab move, Escape closes. Clicking the box shows the pages you visited last. Suggestions are worked out on your PC: nothing you type is sent anywhere before you open it.
- **History** (Ctrl+H): searchable, grouped by day, remove single pages or everything. Up to 5,000 visits in `history.log`; private tabs are never recorded.
- **Download checking:** every finished download is checked by the Aeronix engine (known-malware list, disguised names, tampered signatures, program and script heuristics). Known malware is renamed to `.dangerous` so it cannot be run by accident; suspicious files ask before opening. With Aeronix Antivirus installed the browser uses its full signature list. A download is followed to its end even if you close the tab that started it, and one that breaks off is marked failed after about half a minute. Closing the whole browser still stops it.
- Keyboard shortcuts come from the browser engine, so websites cannot send browser commands. Dangerous pop-up windows open as tabs with the warning page.
- **Panels:** the side panel slides in while the page glides over to make room, and its left edge can be dragged to resize it. Find on page (Ctrl+F) shows the match count.
- Search: Google by default; DuckDuckGo, Brave Search, Startpage, Bing or your own address in Settings.
- Shortcuts: Ctrl+T, Ctrl+N, Ctrl+Shift+N (private window), Ctrl+P, F11, Ctrl+Shift+Delete, Ctrl+W, Ctrl+Shift+T, Ctrl+L, Ctrl+Tab, Ctrl+1..9, Ctrl+D, Ctrl+H, Ctrl+J, Ctrl+F, Ctrl+Shift+G (gaming mode), Ctrl+,, F5, F12.
- Profile and settings: `%LOCALAPPDATA%\AeronixAntivirus\Browser`. The uninstaller removes them unless you keep your data.
- Needs the WebView2 Runtime, which Windows 11 and most Windows 10 PCs already have.

## Security design

- **Hardened process:** safe DLL search path, process mitigation policies, and a single-instance mutex that only Administrators and SYSTEM can open.
- **Locked data folder:** ProgramData is ACL-locked to Administrators and SYSTEM, so normal-user malware cannot edit signatures, exclusions or the quarantine.
- **Encrypted quarantine:** quarantined files are encrypted with AES-256-CBC and every record carries an HMAC-SHA256 seal. A record that was changed is never restored.
- **Signed updates:** signature updates must be RSA-3072 / SHA-256 signed, are downloaded over HTTPS only and are capped in size. Older versions cannot be replayed.
- **Tamper protection:** the protection service runs as SYSTEM, restarts on failure, reopens the window if it is killed and checks the program file's integrity.
- **Safe external commands:** system tools run from System32 by full path with no console window. Every value passed to them is validated first (IPs, domains, paths, hashes).
- **Defender stays on:** Aeronix adds layers and only uses Defender for second opinions. It never turns Defender off.

## Licence and ownership

Copyright (C) 2026 Kurt Eronn Martin.

This is free software under the [GNU General Public License, version 3](LICENSE): you may use, study, change and share it. A shared copy or changed version must stay open source under the same licence and keep the author's name.

**A changed version may not call itself Aeronix or use the Aeronix logo.** The full terms are in [NOTICE.md](NOTICE.md).

The only official downloads are on this project's **Releases** page. A copy from anywhere else may be fake.

Other people's work keeps its own licence, including Microsoft Edge WebView2, [Slint](https://slint.dev/), [adblock-rust](https://github.com/brave/adblock-rust) and the other Rust libraries listed in `Cargo.lock`.
