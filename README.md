# CheatBlock

Blocks websites and applications on Windows and macOS while it runs. The intended use is locking a PC down during a test or assessment.

- **Web filtering**, using the Windows Filtering Platform (WFP):
  - `allowlist`: every app and site is cut off except the listed hosts.
  - `blocklist`: normal internet access, but the listed hosts are blocked.
- **App blocking:**
  - `[block_apps_network]`: the listed executables lose all network access.
  - `[kill_apps]`: the listed executables are closed whenever they start.

All filters live in a WFP *dynamic session*. Windows removes them as soon as
CheatBlock exits, whether you press Enter, press Ctrl+C, close the window, or the process crashes or is
killed. Nothing permanent changes on the machine, and the hosts file and firewall
settings are left alone.

## Build

```
build.bat
```

The script finds the Visual Studio C++ build tools through `vswhere`, writes the exe to `build\cheatblock.exe`, and copies
`cheatblock.ini` next to it.

### macOS

```
sh build.sh
```

This needs the Xcode Command Line Tools (`xcode-select --install`). The script builds a universal binary
(Apple silicon and Intel) at `build/cheatblock` and copies `cheatblock.ini` next to it.

### Both platforms (GitHub Actions)

[.github/workflows/build.yml](.github/workflows/build.yml) builds the Windows and macOS binaries on every
push. Download them from the run's **Artifacts** section. The macOS job also runs a real smoke test: it
blocks `example.com` with pf, closes a test process, then checks that stopping CheatBlock lifts the block
and leaves no pf rules behind.

## Run

```
build\cheatblock.exe --dry-run          # check the config and show what would be blocked (no admin needed)
build\cheatblock.exe                    # enforce (run from an Administrator prompt)
build\cheatblock.exe other.ini          # use a different config file
```

Press **Enter** or **Ctrl+C** to stop. Stopping lifts every block.

On macOS:

```
./build/cheatblock --dry-run            # no root needed
sudo ./build/cheatblock                 # enforce
sudo ./build/cheatblock --cleanup       # remove leftover rules after a force-kill (see below)
```

## Configuration

See [cheatblock.ini](cheatblock.ini). Its sections:

| Section | Purpose |
|---|---|
| `[settings]` | `mode` (allowlist / blocklist / off), `refresh_seconds`, `kill_interval_ms` |
| `[allow_hosts]` | Hosts that stay reachable in allowlist mode |
| `[allow_ranges]` | Allowlist-mode CIDR blocks (IPv4/IPv6), for services whose DNS rotates through many addresses, such as S3. Fill with `aws-ranges.ps1 -Apply` |
| `[allow_ports]` | Allowlist-mode exceptions by `tcp`/`udp` port or range, optionally limited to one exe. Used for WebRTC media, which runs on raw IP addresses |
| `[allow_apps]` | Allowlist-mode: full exe paths left completely unfiltered (e.g. a browser that hosts a Meet call during a demo). Remove it for real exams |
| `[block_hosts]` | Hosts blocked in blocklist mode |
| `[block_apps_network]` | Full exe paths with no network access (environment variables are expanded) |
| `[kill_apps]` | Exe names that are closed on sight. Critical Windows processes are refused |

Hosts can be written as bare names or full URLs. For each host CheatBlock also covers the `www.`
variant and re-resolves its addresses every `refresh_seconds`, so CDN address changes are picked up.

### Finding every domain a site needs

CheatBlock filters by IP address, so it cannot see the HTTP `Referer` or `Origin` headers, which travel inside encrypted HTTPS.
Allowing "everything the exam site loads" therefore means listing each domain the page loads.
Record those domains once with [learn-hosts.ps1](learn-hosts.ps1):

1. With CheatBlock stopped, open the site, press F12, select the **Network** tab and tick **Preserve log**. Then go through the whole exam flow.
2. Right-click any request and choose **Save all as HAR**.
3. Run `powershell -ExecutionPolicy Bypass -File .\learn-hosts.ps1 exam.har` to preview the domains, then repeat the command with `-Apply` added.
4. Run `build.bat`.

## Layout

| File | Role |
|---|---|
| `src/main.cpp` | Argument parsing, elevation check, main loop, shutdown |
| `src/config.*` | INI parser and host/path normalization |
| `src/net_blocker.*` | WFP session, sublayer, transactional filter installation |
| `src/app_blocker.*` | Process scan and termination |
| `src/mac/main.cpp` | macOS entry point: arguments, root check, signals, main loop |
| `src/mac/pf_blocker.*` | macOS network filtering with pf, plus the cleanup watchdog |
| `src/mac/app_killer.*` | macOS process scan (libproc) and termination |

`src/config.*` and `src/log.h` are shared by both platforms.

Filter weights inside the CheatBlock sublayer (higher wins):
block-all `1` < permits `10` < blocked hosts `12` < blocked apps `15`.
A blocked app therefore stays offline even when it connects to an allowed host.

## Changes from LockdownDemo.cpp

`LockdownDemo.cpp` was the starting point. CheatBlock fixes or extends it as follows:

- WFP return codes were ignored. Filters are now added in transactions, so a failure rolls back
  cleanly instead of leaving a partial ruleset.
- Hosts were resolved only once. They are now re-resolved periodically.
- DHCP was blocked in lockdown, which could drop the IP lease during a long session. DHCP is now allowed.
- Filter names were hardcoded to one site. Names now reflect the actual host or app.
- The demo had no blocklist mode, no app blocking and no dry-run. All three are added.

## macOS port

On macOS the network filtering uses **pf**, the packet filter built into macOS, instead of WFP. The config
file and modes are the same.

- **How rules are loaded:** rules go into the pf anchor `com.apple/cheatblock`. The stock `/etc/pf.conf`
  already evaluates every `com.apple/*` anchor, so the main ruleset is never edited. pf is turned on with a
  reference token (`pfctl -E`) and released on exit (`pfctl -X`), so pf stays on if another tool also
  enabled it. A custom `pf.conf` without the `anchor "com.apple/*"` line is detected and reported.
- **Cleanup:** pf has no equivalent of a WFP dynamic session. CheatBlock empties its anchor on Enter,
  Ctrl+C, closing the terminal and `kill`. A small watchdog process also empties it if CheatBlock dies
  without cleaning up (`kill -9`, a crash). If both are killed, run `sudo ./build/cheatblock --cleanup` or
  reboot. pf rules do not survive a restart.
- **No per-app filtering:** pf matches addresses and ports, not applications. On macOS:
  - `[block_apps_network]` and `[allow_apps]` are reported and skipped. Use `[kill_apps]` to stop an app
    instead.
  - `[allow_ports]` entries apply to **all** apps, and their app path is ignored, with a warning.
  Per-app filtering on macOS needs a signed Network Extension, which requires an Apple Developer account.
- **`[kill_apps]` names:** the Windows names work unchanged. `.exe` (or `.app`) is dropped, matching ignores
  case, and a name matches the executable itself and every process inside the app bundle of that name. For
  example, `discord.exe` closes `Discord.app` and its helper processes. Processes are force-killed
  (`SIGKILL`), the equivalent of `TerminateProcess`.
- **Paths:** `$VAR`, `${VAR}` and a leading `~` are expanded. Under `sudo`, `~` means the home folder of the
  user who ran sudo.
- **Open connections are reset at start:** when pf turns on it has no record of connections that were
  already open, so they are cut. Reload the exam page after starting CheatBlock.
- **Helper scripts:** `learn-hosts.ps1` and `aws-ranges.ps1` run under PowerShell 7 on macOS
  (`brew install powershell`, then `pwsh ./learn-hosts.ps1 exam.har`).

## Known limitations

Blocking is IP-based, which has these consequences:

- **Shared IPs (CDNs):** in blocklist mode, blocking a site served by Cloudflare or Akamai can also block
  unrelated sites on the same IP. In allowlist mode, the reverse can happen: an allowed
  CDN IP also lets through other sites hosted on it.
- **Subdomains:** `*.example.com` cannot be matched. List every subdomain the site actually uses, including
  the asset, login and API domains. Use the browser dev tools (Network tab) to find them.
- **DNS on port 53** is open to any destination in allowlist mode so that name resolution works.
  A determined user could tunnel traffic over it. Restricting port 53 to the adapter's DNS
  servers would close that gap.
- **VPNs, proxies and other machines:** an app in `[kill_apps]` is only closed while CheatBlock runs, and
  anyone with admin rights can simply kill CheatBlock. Running it as a protected Windows service
  would be the next step toward making it tamper-resistant.
