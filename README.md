# dispatch

Combine multiple internet connections (Ethernet, Wi-Fi, USB-tethered 4G/5G) through a hybrid SOCKS4/5 & HTTP/HTTPS proxy — with an optional TUN mode on **Windows** (Wintun) and **Linux** (`/dev/net/tun`) to capture all applications automatically.

_Supports **Windows**, **Linux**, and **macOS** (*experimental* — compiled and unit-tested in CI, not yet tested on real macOS hardware)._

### Highlights

- **Single-port hybrid proxy**: auto-detects SOCKS4/5 (TCP + UDP) and HTTP/HTTPS (`CONNECT` and plain HTTP with keep-alive) on one port, with optional authentication.
- **Optional TUN mode (Windows & Linux)**: captures all TCP/UDP traffic system-wide — including apps that ignore proxy settings (Steam, game launchers, CLI tools) — via Wintun (SHA-256 verified user-supplied driver import) on Windows and `/dev/net/tun` + policy routing (`fwmark`) on Linux.
- **Smart load balancing & failover**: `smooth-wrr`, `adaptive`, `least-conn`, and `wrr` strategies with one-click use-case presets, relative weights, quarantine, and background probing.
- **Per-app & per-domain routing**: pin specific processes or domains to a chosen interface and keep sensitive sessions sticky on one IP.
- **Local Web UI & Windows desktop integration**: loopback-only dashboard with real-time throughput charts, onboarding, launcher shortcuts, automatic Windows system proxy, and system tray controls.

> **Note:** This repository is a modified fork of [alexkirsz/dispatch](https://github.com/alexkirsz/dispatch) (by Alexandre Kirszenberg, originally a Rust rewrite of [dispatch-proxy](https://github.com/alexkirsz/dispatch-proxy)), which is no longer actively maintained. It retains the original `MIT OR Apache-2.0` dual license.

## Quick links

- [Installation](#installation)
- [Rationale](#rationale)
- [Use Cases](#use-cases)
- [Usage](#usage)
- [Web UI & System Tray](#web-ui--system-tray)
- [TUN Mode (Windows & Linux)](#tun-mode-windows--linux--all-applications-including-steam)
- [Examples](#examples)
- [How It Works](#how-it-works)
- [License](#license)

## Installation

### From pre-built binaries

Pre-built archives for Windows, Linux, and macOS *(experimental)* (with `SHA256SUMS.txt`) are published on the **Releases** page of this repository when a version tag (`v*`) is pushed.

### Building from source

You'll need Rust 1.91+ (or latest stable via [rustup](https://rustup.rs/)).

```
cargo build --release
```

This produces `target/release/dispatch` (`target\release\dispatch.exe` on Windows).

### From crates.io (upstream)

```
cargo install dispatch-proxy
```

> Note: the `dispatch-proxy` crate on crates.io points to the original upstream release and does **not** include the changes in this fork. Use this repository's Releases page or build from source instead.

## Rationale

You often find yourself with multiple unused internet connections—be it a 5G USB-tethered phone or a secondary Wi-Fi network—that your system won't let you use alongside your primary one.

From the original author ([alexkirsz/dispatch](https://github.com/alexkirsz/dispatch)):

> For instance, my first student residence used to provide me with cabled and wireless internet accesses. Both were separately capped at a bandwidth 1,200kB/s. My 3G mobile internet access provided me with an additional 400kB/s. Combining all of these with dispatch and a download manager resulted in a 2,800kB/s effective bandwidth!

## Use cases

- **Multi-connection downloads & game launchers**: combine Ethernet and USB-tethered phone bandwidth in download managers, BitTorrent clients, Steam, and compatible game launchers;
- **Parallel uploads & cloud backups**: boost upload throughput for tools that open multiple simultaneous connections (e.g. multipart cloud backups, `rclone`, BitTorrent seeding, or parallel file transfers);
- **System-wide routing for compatible apps**: enable the Windows system proxy automatically with `--system-proxy` (or configure macOS / Linux proxy settings manually) to route browsers and launchers through a single port supporting both SOCKS4/5 and HTTP/HTTPS;
- **Per-app & per-domain routing**: pin specific applications or domains to a chosen interface (`--process-route`, `--route`, or the Web UI dropdown) and keep sensitive web sessions on one IP (`--sticky-process`, `--sticky-domain`, `--sticky-hosts`);
- **Failover & live link control**: stay connected automatically when one link drops (quarantine + background probing), or pause Ethernet in one click from the dashboard so downloads run on your phone while keeping low latency for gaming on Ethernet;
- **Shared LAN proxy**: bind the proxy listener (with optional `--username` / `--password` authentication) to share your combined Ethernet + mobile bandwidth with other devices on your local network (the Web UI itself stays strictly loopback-only).

## Usage

```
$ dispatch
A SOCKS4/5 (TCP+UDP) and HTTP/HTTPS proxy that balances traffic between multiple internet connections

Usage: dispatch [OPTIONS] [COMMAND]

Commands:
  list         Lists all available network interfaces
  config-path  Prints the default persistent configuration file path (AppData)
  shortcut     Installs, removes, or checks the Start Menu / Applications launcher shortcut
  proxy-reset  Resets the Windows user system proxy (useful after a forced shutdown)
  tun-setup    Verifies and extracts wintun.dll from an official user-downloaded wintun-0.14.1.zip archive
  start        Starts the hybrid SOCKS4/5 (TCP+UDP) & HTTP/HTTPS proxy server
  help         Print this message or the help of the given subcommand(s)

Options:
  -d, --debug        Write debug logs to stdout instead of a file
      --no-log-file  Disable writing log files to disk
  -h, --help         Print help
  -V, --version      Print version
```

```
$ dispatch start -h
Starts the hybrid SOCKS4/5 (TCP+UDP) & HTTP/HTTPS proxy server

Usage: dispatch start [OPTIONS] [ADDRESSES]...

Arguments:
  [ADDRESSES]...  The network interface names or IP addresses to dispatch to, in the form of <address>[/priority]

Options:
  -c, --config <CONFIG>                    Path to a TOML configuration file (CLI flags override file values; defaults to AppData)
      --ip <IP>                            Which IP to accept connections from [default: 127.0.0.1]
      --port <PORT>                        Which port to listen to for connections [default: 1080]
      --strategy <STRATEGY>                Load balancing strategy [default: smooth-wrr] [possible values: smooth-wrr, wrr, least-conn, adaptive]
      --connect-timeout <CONNECT_TIMEOUT>  Connection and handshake timeout in seconds [default: 10]
      --ipv4-only                          Ignore IPv6 addresses when resolving interfaces and hostnames
      --stats-interval <STATS_INTERVAL>    Print live traffic statistics every N seconds (0 disables) [default: 5]
      --refresh-interval <REFRESH_INTERVAL> Re-resolve named network interfaces every N seconds (0 disables) [default: 15]
      --max-connections <MAX_CONNECTIONS>   Maximum concurrent proxied connections (0 = unlimited) [default: 1024]
      --idle-timeout <IDLE_TIMEOUT>         Close idle tunnels/UDP relays after N seconds (0 disables) [default: 300]
      --health-check-target <TARGET>        TCP target (host:port) probed to bring quarantined interfaces back online ("" disables TCP probe) [default: 1.1.1.1:443]
      --sticky-hosts                        Keep the same outgoing interface per domain
      --sticky-domain <PATTERN>             Domain pattern that should stay sticky on one interface (repeatable)
      --route <PATTERN=INTERFACE>           Pin a domain pattern to a specific interface/IP (repeatable)
      --process-route <EXE=INTERFACE>       Pin a local process (e.g. Discord.exe or firefox) to a specific interface/IP (repeatable)
      --sticky-process <EXE>                Keep the same outgoing interface per domain for a local process (repeatable, e.g. msedge.exe or Safari)
      --web-ui <ADDR>                       Start an optional local Web UI dashboard on this loopback address (e.g. 127.0.0.1:9090 or [::1]:9090)
      --tray                                Show a Windows system tray icon with quick controls
      --system-proxy                        Automatically enable the Windows user system proxy on start and restore it on exit
      --winhttp                            Also import/reset the Windows WinHTTP proxy when using --system-proxy (requires Administrator)
      --proxy-bypass <PROXY_BYPASS>        Semicolon-separated bypass list used with --system-proxy [default: localhost;127.0.0.1;192.168.*;10.*;<local>]
      --tun                                Enable optional TUN mode (Windows Wintun or Linux /dev/net/tun) to capture all apps
      --tun-address <CIDR>                 Virtual IPv4 CIDR assigned to the Dispatch TUN adapter [default: 198.18.0.1/24]
      --tun-mtu <MTU>                      MTU for the Dispatch TUN adapter [default: 1500]
      --wintun-dll <PATH>                  Custom path to wintun.dll (Windows only; defaults to next to dispatch.exe or %LOCALAPPDATA%\Dispatch\wintun.dll)
      --username <USERNAME>                Require proxy authentication (username; requires --password)
      --password <PASSWORD>                Require proxy authentication (password; requires --username)
  -h, --help                               Print help
```

## Web UI & System Tray

Launching `dispatch` (`dispatch.exe` on Windows) directly with no subcommand starts desktop mode: it enables the local Web UI (`http://127.0.0.1:9090`) on all platforms (and the system tray icon on Windows), and opens the Web UI automatically in **onboarding mode** when no interfaces are configured yet.

### Dashboard

- **KPIs & session controls**: total download/upload rates, active connections, cumulative volume, human-readable uptime, single-interface aggregation warnings, **`Reset stats`** button (`POST /api/stats/reset`), and clean **`Stop`** button (restores the Windows system proxy before exiting).
- **Real-time throughput chart (60 s)**: **`Download` / `Upload`** toggle, graduated Y-axis ticks, **Peak / Avg** summary, and an interactive hover crosshair tooltip showing per-interface rates.
- **Network interfaces table** (fixed column widths): color dot linked to the chart, traffic **Share (%)** bar, failure count badges (`N err`), TCP connect latency, live weight `-`/`+`, and `Pause`/`Resume`.
- **Source applications table** (fixed column widths): identifies local client processes across all three OSes — **Windows** (`GetExtendedTcpTable`), **macOS** (`lsof`), and **Linux** (`/proc/net/tcp*` + `/proc/<pid>/fd`) — and exposes a one-click **Routing** selector (`Balanced`, `Sticky`, or `Pin: <interface>`) applied immediately and saved when `dispatch.toml` exists. On all OSes, elevated/other-user system processes that cannot be inspected without Administrator/`root` rights fall back to `pid:<id>` (or client IP) with `-` routing because PIDs change on every restart.

### Configuration tab

- Select active network interfaces and weights live, choose the load-balancing strategy (with one-click use-case presets and live explanations), toggle the Windows system proxy, system tray (Windows), **`IPv4 only`**, and launcher shortcut, with secondary options tucked inside collapsible **`Advanced tuning & limits`** and **`3. Advanced routing, bypass & proxy authentication`** sections.
- **IPv4 only advisor & `Test IPv6`**: live passive recommendation based on your selected interfaces (zero network traffic), plus an on-demand **`Test IPv6`** active TCP probe (`1.1.1.1:443` vs `[2606:4700:4700::1111]:443`, 2 s timeout) that checks real reachability and latency and offers a one-click apply button.

### Choosing a strategy & weights

| Use case | Strategy | How weights are used |
| --- | --- | --- |
| **Max download speed** (Steam, Epic, torrents, download managers) | `smooth-wrr` *(recommended)* | Splits connections evenly according to your ratio (e.g. `5/5` = 50/50, `7/3` = 70/30) with no bursts. |
| **Auto / Variable 5G** (fluctuating mobile speed) | `adaptive` | Starts from your weights, then automatically shifts traffic toward the faster, lower-latency link (15% probe floor). |
| **Everyday browsing** (web, chat, long-lived sessions) | `least-conn` | Picks whichever link has the fewest active connections relative to its weight. |
| **Legacy burst distribution** | `wrr` | Sends bursts of `N` consecutive connections per link before switching (usually less smooth than `smooth-wrr`). |

Weights are **relative ratios** (not Mbps limits): with **2 interfaces**, clicking `+` / `-` on one interface automatically counter-balances the other (e.g. `5/5` → `6/4`). With **3+ interfaces**, the Web UI enforces a minimum of `1` per interface and a maximum total weight of `100` per IP family.

### Security & efficiency

- The Web UI strictly binds to loopback addresses (`127.0.0.1` or `::1`) — non-loopback addresses are rejected both on startup and in `/api/config` / `dispatch.toml`.
- Includes DNS-rebinding (`Host` header) and CSRF (`Origin` header) checks on API endpoints; saved proxy passwords are never returned to the browser (`has_password` only).
- Because the Web UI has no separate login token, it is intended for trusted single-user machines where local session processes may access `127.0.0.1:9090`.
- Browser polling pauses automatically when the tab is hidden or on the *Configuration* tab, and server-side history sampling pauses when no viewer has polled recently.
- Alerts are dismissible (`×`), and communication-error banners clear automatically once polling recovers.

### System tray (Windows) & desktop control (macOS / Linux)

On **Windows**, right-click the tray icon for quick controls (double-click to toggle the console window):

- **`TUN Mode (All Apps)`** — toggle Windows Wintun capture on/off live (disables Windows System Proxy while active)
- **`Windows System Proxy`** — toggle the user WinINet proxy on/off live
- **`Open Web UI`** — open the local dashboard in your default browser
- **`Show / Hide Console`** — show or hide the console window (console stats output pauses automatically while hidden)
- **`Quit Dispatch`** — exit cleanly and restore the previous Windows proxy settings

On **macOS and Linux**, `--tray` is not supported yet — use the Web UI (`http://127.0.0.1:9090`, including its **`Stop`** button) or press `Ctrl+C` in the terminal to stop Dispatch cleanly.

### Platform support overview

| Feature | Windows | macOS *(experimental)* | Linux |
| --- | --- | --- | --- |
| Hybrid proxy (SOCKS4/5 TCP+UDP, HTTP/HTTPS) | Yes | Yes | Yes |
| Outbound interface binding | `IP_UNICAST_IF` / `IPV6_UNICAST_IF` | `IP_BOUND_IF` / `IPV6_BOUND_IF` | `SO_BINDTOIFINDEX` |
| Local Web UI & onboarding | Yes | Yes | Yes |
| Config & logs directory | `%LOCALAPPDATA%\Dispatch\` | `~/Library/Application Support/Dispatch/` | `~/.local/share/Dispatch/` |
| Launcher shortcut (`dispatch shortcut`) | Start Menu `.lnk` | `~/Applications/Dispatch.app` | `~/.local/share/applications/dispatch.desktop` |
| Interface hot-refresh | Event-driven (`NotifyIpInterfaceChange`) + polling | Polling (`--refresh-interval`) + error refresh | Polling (`--refresh-interval`) + error refresh |
| Auto system proxy (`--system-proxy` / `proxy-reset`) | Yes (WinINet + optional WinHTTP) | Manual (System Settings / `networksetup` / env) | Manual (Desktop Settings / env) |
| TUN mode (`--tun`, all apps incl. Steam) | Yes (Admin + user-supplied `wintun.dll`) | Not supported | Yes (`root` or `CAP_NET_ADMIN`, `/dev/net/tun`) |
| System tray icon (`--tray`) | Yes | Not supported (use Web UI / CLI) | Not supported (use Web UI / CLI) |
| Per-process tracking & routing | Yes (`GetExtendedTcpTable`) | Yes (`lsof`) | Yes (`/proc/net/tcp*` + `/proc/<pid>/fd`) |

> **macOS status:** macOS binaries (`aarch64` and `x86_64`) are built and unit-tested in GitHub Actions CI, but have **not** been tested on real macOS hardware. Feedback and bug reports from macOS users are welcome.

## Examples

### First run & persistent configuration

You can launch `dispatch` (`dispatch.exe` on Windows) directly or run `dispatch start` without arguments. Settings and logs are stored together in your local application data directory (check the exact config path with `dispatch config-path`):

- **Windows**: `%LOCALAPPDATA%\Dispatch\dispatch.toml` and `%LOCALAPPDATA%\Dispatch\logs`
- **macOS**: `~/Library/Application Support/Dispatch/dispatch.toml` and `~/Library/Application Support/Dispatch/logs`
- **Linux**: `~/.local/share/Dispatch/dispatch.toml` and `~/.local/share/Dispatch/logs` (respects `$XDG_DATA_HOME`)

If no interfaces are configured yet, `dispatch` starts in **onboarding mode**, opens the local Web UI (`http://127.0.0.1:9090`), and guides you through selecting your network interfaces, weights, strategy, and system proxy toggle (Windows). Saved changes apply immediately without restarting.

You can also add a launcher shortcut from the Web UI prompt/Configuration tab or via CLI: `dispatch shortcut` (check with `dispatch shortcut --status`, remove with `dispatch shortcut --remove`):

- **Windows**: `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Dispatch.lnk`
- **macOS**: `~/Applications/Dispatch.app`
- **Linux**: `~/.local/share/applications/dispatch.desktop` (respects `$XDG_DATA_HOME`)

```
$ dispatch list
```

Lists all available network interfaces.

```
$ dispatch start 192.168.1.20 fdaa:bbcc:ddee:0:1:2:3:4
```

Dispatch incoming connections to local addresses `192.168.1.20` and `fdaa:bbcc:ddee:0:1:2:3:4`.

```
$ dispatch start 172.20.10.2/7 192.168.1.20/3
```

Dispatch incoming connections to `172.20.10.2` (e.g. phone tethering) 7 times out of 10 and to `192.168.1.20` (e.g. local Ethernet) 3 times out of 10, interleaved evenly using Smooth Weighted Round Robin.

```
$ dispatch start --strategy least-conn --ipv4-only 192.168.100.5/7 192.168.1.20/3
```

Use weighted least-connections balancing over IPv4 only.

```
$ dispatch start --config dispatch.toml
```

Example `dispatch.toml`:

```toml
ip = "127.0.0.1"
port = 1080
strategy = "smooth-wrr"
system_proxy = true
winhttp = false
# tun = false
# tun_address = "198.18.0.1/24"
# tun_mtu = 1500
# wintun_dll = "C:\\path\\to\\wintun.dll"
# connect_timeout = 10
# ipv4_only = false
stats_interval = 2
refresh_interval = 15
max_connections = 1024
idle_timeout = 300
# health_check_target = "1.1.1.1:443"
# sticky_hosts = false
sticky_domains = ["*.cloudflare.com"]
# routes = ["*.example.com=Ethernet"]
# process_routes = ["Discord.exe=Ethernet"]
# sticky_processes = ["msedge.exe"]
# web_ui = "127.0.0.1:9090" # loopback only (127.0.0.1 or ::1)
# tray = true
# no_log_file = false
# username = "user"
# password = "secret"
proxy_bypass = 'localhost;127.0.0.1;192.168.*;10.*;<local>'
addresses = [
  # Check your interface names with `dispatch list`:
  # Windows: "Ethernet 2/7", "Ethernet/3" | macOS: "en5/7", "en0/3" | Linux: "usb0/7", "eth0/3"
  "Ethernet 2/7",
  "Ethernet/3",
]
```

### TUN mode (Windows & Linux — all applications including Steam)

Some applications (such as **Steam**, **Epic Games Launcher**, **Battle.net**, **EA App**, **Ubisoft Connect**, and many CLI tools/games) ignore system proxy settings. Optional **TUN mode** creates a temporary L3 virtual adapter (**Wintun**, named `Dispatch` on Windows; `/dev/net/tun`, named `dispatch0` on Linux) and captures TCP and UDP traffic automatically across all applications without configuring proxies inside each app.

#### Windows setup (one time)

1. Download the official **`wintun-0.14.1.zip`** archive yourself from [https://www.wintun.net/](https://www.wintun.net/) (Dispatch never downloads it automatically).
   - Expected SHA-256: `07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51`
2. Import it using either:
   - The **Web UI** (*Configuration* tab → **TUN Mode (All Apps — Windows Wintun)** → **Import `wintun-0.14.1.zip`**), or
   - The CLI: `dispatch tun-setup path\to\wintun-0.14.1.zip`
   Dispatch verifies the archive's SHA-256 **before** extracting the matching architecture's `wintun.dll` into `%LOCALAPPDATA%\Dispatch\wintun.dll`. (You may also place `wintun.dll` next to `dispatch.exe` or pass `--wintun-dll <PATH>`.)
3. Run Dispatch **as Administrator** (or click **Restart as Administrator** in the Web UI), then toggle **TUN Mode** on in the Dashboard header, system tray, or start with `dispatch start --tun`.

#### Linux setup & safety

Linux TUN mode uses the kernel's native `/dev/net/tun` interface and requires `iproute2` (`ip` command) plus either `root` or the `CAP_NET_ADMIN` capability (no external driver download needed):

- **Option 1 (no `sudo` on each run — recommended):**
  ```sh
  sudo setcap cap_net_admin=ep /path/to/dispatch
  dispatch start --tun
  ```
- **Option 2 (run directly as root):**
  ```sh
  sudo dispatch start --tun
  ```

You can also toggle **TUN Mode** live from the Web UI header once running with `root` or `CAP_NET_ADMIN`.

**Linux routing & safety:**

- Dispatch never modifies your physical interfaces or the `main` routing table's default routes. It puts `default dev dispatch0` inside an isolated routing table (`table 51880`) and adds two policy rules:
  - `pref 5190`: `lookup main suppress_prefixlength 0` (local/LAN routes in `main` always stay preferred)
  - `pref 5200`: `not fwmark 0xd15a lookup 51880`
- Dispatch marks its own outbound physical sockets with **`SO_MARK = 0xD15A`** (in addition to `SO_BINDTOIFINDEX`), so they bypass `table 51880` and never loop back into `dispatch0`.
- On normal exit **or** forced kill (`SIGKILL`), the kernel destroys `dispatch0` and empties `table 51880` automatically; an empty table falls back to `main`, so you never lose connectivity. Any leftover `5190`/`5200` rules are cleaned up automatically on exit and on the next TUN start.
- **Strict reverse-path filtering (`rp_filter = 1`) tip:** on multi-NIC Linux distributions that enforce strict RPF (some Ubuntu/Debian/Fedora setups), asymmetric return packets may be dropped. If a secondary interface stalls under TUN mode, switch RPF to loose mode (`sudo sysctl -w net.ipv4.conf.all.rp_filter=2`).

> **Tip:** Applications that keep persistent HTTP keep-alive connection pools (such as game launchers like Steam, download managers, and browsers) may reuse already-open TCP sockets even across pause/resume. If an ongoing transfer does not pick up a change immediately (toggling TUN mode, pausing an interface, or updating strategy/routing), restart the application so it opens fresh connections.

**Safety notes:**

- Physical network adapters, Windows Firewall rules, Winsock settings, and your existing `0.0.0.0/0` / `::/0` default routes are **never modified or deleted**.
- TUN mode adds only ephemeral split-default routes (`0.0.0.0/1` + `128.0.0.0/1`, plus `::/1` + `8000::/1` when IPv6 is active) attached to the `Dispatch` Wintun adapter (`198.18.0.1/24` by default). On normal exit **or** forced kill/crash, Windows destroys the virtual adapter and removes its routes automatically.
- Enabling TUN mode automatically disables the **Windows System Proxy** (the local SOCKS/HTTP proxy on `127.0.0.1:1080` remains active for manually configured apps such as qBittorrent).
- Loop prevention excludes the `Dispatch` adapter and its subnet from interface listings, binds all outbound sockets strictly to physical interfaces via `IP_UNICAST_IF` / `IPV6_UNICAST_IF`, and ignores packets owned by Dispatch's own PID.
- If **IPv4 only** is enabled, TUN only captures IPv4 (`0.0.0.0/1` + `128.0.0.0/1`). On dual-stack networks where a physical adapter has working native IPv6, some apps may prefer IPv6 and bypass TUN unless you disable **IPv4 only** (or disable IPv6 on that adapter).
- **Note on Wintun license:** `wintun.dll` is published and signed by WireGuard LLC under its own license and is **not** bundled with Dispatch or committed to this repository.

### System proxy setup (Windows, macOS, Linux)

Because `dispatch` auto-detects SOCKS4/5 (including `UDP ASSOCIATE`) and HTTP/HTTPS (`CONNECT` and plain HTTP with keep-alive) on the same port, you can route browsers and compatible apps through `127.0.0.1:1080`.

#### Windows (automatic or manual)

On Windows, you can let `dispatch` manage the user system proxy automatically:

```
$ dispatch start --system-proxy 172.20.10.2/7 192.168.1.20/3
```

*(Replace with your own local IPs or interface names from `dispatch list`.)*

Add `--winhttp` in an Administrator terminal if you also want WinHTTP synced and automatically reset on exit. If `dispatch` is ever killed forcefully, run:

```
$ dispatch proxy-reset
```

(Add `--winhttp` in an Administrator terminal to also reset WinHTTP.)

This backs up your current `HKCU\...\Internet Settings` values (`ProxyEnable`, `ProxyServer`, `ProxyOverride`), enables the proxy with local bypass rules, notifies Windows/browsers immediately via WinINet, and restores your previous settings on exit (`Ctrl+C`, `Ctrl+Break`, window close, or system shutdown) — without requiring Administrator rights.

Alternatively, configure it manually:

1. Start `dispatch start 172.20.10.2/7 192.168.1.20/3`.
2. Open **Settings → Network & internet → Proxy → Manual proxy setup → Use a proxy server**.
3. Set **IP address** to `127.0.0.1` and **Port** to `1080`, then save.
4. *(Optional, for apps using WinHTTP)* In an Administrator PowerShell: `netsh winhttp import proxy source=ie` (to revert later: `netsh winhttp reset proxy`).

#### macOS (manual, experimental)

1. Start `dispatch start 172.20.10.2/7 192.168.1.20/3` (or interface names from `dispatch list`, e.g. `en5/7 en0/3`).
2. **GUI**: open **System Settings → Network → (your active service) → Details… → Proxies**, enable **Web Proxy (HTTP)**, **Secure Web Proxy (HTTPS)**, and/or **SOCKS Proxy**, and set server `127.0.0.1`, port `1080`.
3. **CLI (`networksetup`)**:
   ```sh
   # Enable (replace "Wi-Fi" with your service name from `networksetup -listallnetworkservices`)
   networksetup -setwebproxy "Wi-Fi" 127.0.0.1 1080
   networksetup -setsecurewebproxy "Wi-Fi" 127.0.0.1 1080
   networksetup -setsocksfirewallproxy "Wi-Fi" 127.0.0.1 1080

   # Disable when done
   networksetup -setwebproxystate "Wi-Fi" off
   networksetup -setsecurewebproxystate "Wi-Fi" off
   networksetup -setsocksfirewallproxystate "Wi-Fi" off
   ```
4. **Terminal apps only**:
   ```sh
   export http_proxy="http://127.0.0.1:1080"
   export https_proxy="http://127.0.0.1:1080"
   export all_proxy="socks5h://127.0.0.1:1080"
   export no_proxy="localhost,127.0.0.1,192.168.0.0/16,10.0.0.0/8"
   ```

#### Linux (manual)

1. Start `dispatch start 172.20.10.2/7 192.168.1.20/3` (or interface names from `dispatch list`, e.g. `usb0/7 eth0/3`).
2. **GUI**:
   - **GNOME**: **Settings → Network → Network Proxy → Manual** → set HTTP, HTTPS, and/or SOCKS Host to `127.0.0.1`, port `1080`.
   - **KDE Plasma**: **System Settings → Network → Proxy → Use manually specified proxy configuration** → set HTTP, HTTPS, and/or SOCKS to `127.0.0.1`, port `1080`.
3. **Terminal / CLI apps**:
   ```sh
   export http_proxy="http://127.0.0.1:1080"
   export https_proxy="http://127.0.0.1:1080"
   export all_proxy="socks5h://127.0.0.1:1080"
   export no_proxy="localhost,127.0.0.1,192.168.0.0/16,10.0.0.0/8"
   ```

## How It Works

Whenever the proxy server receives a connection request, it inspects the first byte to detect SOCKS4/5 (`CONNECT` and `UDP ASSOCIATE`, with optional RFC 1929 authentication) or HTTP/HTTPS (`CONNECT` and plain HTTP with keep-alive, with optional Basic `Proxy-Authorization`). It resolves destinations while filtering DNS answers to the IP families configured locally, selects a local interface using **Smooth Weighted Round Robin** (default), **Weighted Round Robin**, **Weighted Least Connections**, or **Adaptive** (automatically weighted by measured throughput and TCP connect latency), and binds the outgoing socket to that interface (`IP_UNICAST_IF` / `IPV6_UNICAST_IF` on Windows, `SO_BINDTOIFINDEX` on Linux, `IP_BOUND_IF` / `IPV6_BOUND_IF` on macOS).

Named network interfaces are automatically re-resolved in the background — using Windows event-driven change notifications (`NotifyIpInterfaceChange` / `NotifyUnicastIpAddressChange`) with adaptive fallback polling on Windows, and periodic polling (`--refresh-interval`) on macOS/Linux (plus immediate refresh on `AddrNotAvailable` errors on all OSes) — and missing/disconnected interfaces are skipped gracefully at startup as long as at least one endpoint is available. Quarantined interfaces are actively probed over both IPv4 and IPv6 in the background and restored automatically once healthy. Optional `--sticky-hosts`, `--sticky-domain`, `--route`, `--process-route`, and `--sticky-process` rules (using local process identification via `GetExtendedTcpTable` on Windows, `lsof` on macOS, and `/proc/net/tcp*` + `/proc/<pid>/fd` on Linux, falling back to `pid:<id>` or client IP without elevated rights) keep sensitive sessions on one interface or pin domains/applications to a chosen interface, while `--max-connections` and `--idle-timeout` protect against descriptor exhaustion. Live throughput and connection stats (with a combined `TOTAL` row and `[sources]` breakdown) update in place in interactive terminals and pause automatically when the Windows console window is hidden via the system tray. Logs rotate daily in the local app directory (`%LOCALAPPDATA%\Dispatch\logs` on Windows, `~/Library/Application Support/Dispatch/logs` on macOS, `~/.local/share/Dispatch/logs` on Linux; can be disabled with `--no-log-file`).

**Beware:** `dispatch` balances traffic at the **connection** level. A single TCP connection always uses one interface, so throughput gains apply to applications that open multiple parallel connections.

#### License

<sup>
Licensed under either of <a href="LICENSE-APACHE">Apache License, Version
2.0</a> or <a href="LICENSE-MIT">MIT license</a> at your option.
</sup>

<br>

<sub>
Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this crate by you, as defined in the Apache-2.0 license, shall
be dual licensed as above, without any additional terms or conditions.
</sub>
