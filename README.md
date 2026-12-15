# ModBox VPN

A clean-room, modular Windows desktop VPN client powered by official open-source **`sing-box`** and **Python 3.12 + Edge WebView2 (`pywebview`)**.

Built to replicate House VPN's smooth, buffer-free YouTube/streaming defaults **without** Discord pairing lock-in, server allowlists, or bloat — while adding **universal config import**, **website/domain + app split tunneling**, and a **plug-in module architecture** where every feature can be toggled off or deleted cleanly.

---

## Why It Streams Smoothly (Pre-set Engine Defaults)

Out of the box, `core/config_builder.py` generates the exact `sing-box 1.14` profile that eliminates YouTube buffering:

- **TUN Stack**: `mixed` (Windows native kernel CUBIC TCP + gVisor UDP)
- **TUN MTU**: `1400`, `auto_route: true`, `strict_route: true`, `endpoint_independent_nat: true`, server IP `/32` excluded
- **QUIC Block**: `udp/443 -> reject` (prevents QUIC-over-TCP congestion collapse in Chrome/YouTube)
- **Strict IPv4 DNS**: `remote-dns` = `https://8.8.8.8/dns-query` via proxy, `direct-dns` = `tcp://8.8.8.8`, `strategy: "ipv4_only"`, `ip_version: 6 -> reject`
- **Editable Anytime**: Every engine parameter is editable in **Settings → Advanced Engine** (with a one-click **Reset to Fast Defaults** button).

---

## Project Architecture (How Every Part Works)

```text
modbox-vpn/
├── app.py                      # Entry point, pywebview Edge WebView2 window, ApiBridge
├── run_admin.bat               # One-click Administrator launcher (required for TUN & WFP Kill Switch)
├── features.json               # Master module registry — toggle or delete features here
├── bin/sing-box.exe            # Official open-source sing-box binary
├── core/
│   ├── storage.py              # Atomic thread-safe JSON storage (data/*.json)
│   ├── registry.py             # Loads/unloads modules strictly from features.json
│   ├── config_builder.py       # Pure sing-box 1.14 JSON generator (TUN, DNS, Split Tunnel, Limiter)
│   └── singbox_runner.py       # Runs `sing-box run -c stdin`, resolves server IP, streams logs, validates via `sing-box check`
├── modules/                    # Each feature is an independent, removable plugin!
│   ├── base.py                 # BaseModule lifecycle hooks (on_start, contribute_config, on_connected, ...)
│   ├── configs.py              # Universal URI parser (vless/vmess/trojan/ss/hy2/tuic/wg), subscriptions, manual/JSON, ping
│   ├── split_tunnel.py         # App (process_name + live process picker) + Website/Domain/IP split tunneling
│   ├── traffic_stats.py        # Clash API WebSocket speed graphs, per-app VPN/Direct bytes, active connections, Quota Cap
│   ├── bandwidth_limiter.py    # Local asyncio token-bucket SOCKS5 relay per throttled exe (works on ALL protocols)
│   ├── lan_proxy.py            # Asyncio 0.0.0.0:2080 HTTP/SOCKS5 LAN gateway -> sing-box mixed-in + client tracker/blocklist
│   ├── kill_switch.py          # Crash-safe dynamic WFP (fwpuclnt.dll) Kill Switch (auto-clears on exit/crash)
│   ├── live_logs.py            # Categorized real-time log viewer (DNS/TUN/Proxy/LAN/Limiter/KillSwitch/Errors)
│   └── windows_integration.py  # System tray, minimize-to-tray, Task Scheduler auto-start, auto-connect, sleep prevention
├── ui/                         # Zero-build-step vanilla HTML/CSS/JS frontend for Edge WebView2
│   ├── index.html
│   ├── styles.css
│   └── app.js
└── tests/                      # Automated pytest suite including live `sing-box.exe check` validation
```

---

## How to Run

1. **Recommended (for TUN Mode & Kill Switch)** — double-click **`run_admin.bat`** (requests UAC elevation), or run from an elevated PowerShell:
   ```powershell
   .\.venv\Scripts\python.exe app.py
   ```
2. **Disconnect House VPN / v2rayN TUN first** before clicking Connect in ModBox VPN so two TUN adapters don't compete for `0.0.0.0/0` routes.

---

## How to Remove or Add Features

### Disable a feature instantly
- Open **Settings → Module Manager** in the UI and flip its toggle OFF, **or** set `"enabled": false` in `features.json`.
- Both its Python backend module and its sidebar tab are unloaded immediately.

### Permanently delete a feature
1. Remove its object from `features.json`.
2. Delete its file in `modules/<feature>.py`.
3. Everything else continues working cleanly with zero broken imports.

### Add a brand-new feature
1. Create `modules/my_feature.py` subclassing `BaseModule` (`modules/base.py`) and implement any lifecycle hooks (`on_start`, `contribute_config`, `on_before_connect`, `on_connected`, `on_disconnected`, `on_shutdown`, `get_api`).
2. Add an entry for it in `features.json` (with `"tab_id": "tab-my-feature"` if it has a UI tab).
3. Add a matching `<section class="tab-panel" id="tab-my-feature">` in `ui/index.html` and call your backend methods with `callMod("my_api_method", [...])` — no changes to `app.py` required!
