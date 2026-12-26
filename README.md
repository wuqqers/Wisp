# Wisp

A small WireGuard client for Windows. It does not use the official WireGuard app or CLI tools; it reads a standard WireGuard `.conf` file and runs the tunnel inside the app.

<p align="center">
  <img src="docs/screenshot.png" alt="Wisp screenshot" width="360" />
</p>

> Status: personal/experimental project. It has not been security-audited for production use.

**English** | [Türkçe](README.tr.md)

## Why Wisp exists

While trying to connect to Proton VPN over WireGuard, I ran into a strange problem: the handshake completed, but there was no internet. Keys, DNS, and MTU were all correct. Logs showed the connection dropping right after the initial handshake. Most likely, my ISP was detecting and blocking WireGuard traffic.

The fix turned out to be simple: connect on port 443 and send a few random packets on the same port right before the handshake. But doing that with the official WireGuard app meant embedding a PowerShell command in the config and enabling script execution in the registry. The port was also fixed, so if the connection didn't stick, I had to change it manually.

Wisp bundles this workaround into a single app. You pick your config and press **Connect**. It sends the random packets itself, retries with a different port when needed, and only reports "Connected" after real data comes through the tunnel.

## What it does

- Reads standard WireGuard `.conf` files (`[Interface]` / `[Peer]`).
- Resolves the endpoint IP and adds a `/32` route for the endpoint.
- Sends 5 random junk packets (60-400 bytes, 100 ms apart) from the same UDP socket before the handshake.
- Tries port/local-port combinations until handshake + in-tunnel DNS proof succeeds.
- Treats success as "real DNS answer through the tunnel", not just "handshake completed".
- Routes traffic through the tunnel with `0.0.0.0/1` + `128.0.0.0/1` (full tunnel).
- Applies a basic Windows WFP kill switch (dynamic session; no persistent filters left behind).
- Retries automatically when the connection drops (with backoff).
- Minimizes to the system tray and shows connection status.
- **Video mode** (single toggle): probes ports and picks the lowest-latency one, uses a lower-latency UDP/Wintun wait path, and applies MTU fallbacks automatically.
- **Settings drawer**: MTU override, download/upload counters, last handshake, and selected server port.

## Security / privacy notes

- Hook fields like `PreUp/PostUp/PreDown/PostDown` are **not executed**; they are ignored.
- Private keys are not written to logs, error messages, or the UI.
- "Save protected copy" stores the config locally using Windows DPAPI.
- The app requires **Administrator** privileges because it changes routes/DNS/network state.
- Do not commit real config files (`*.conf`). `.gitignore` already blocks them.

## Requirements

- Windows 10/11 x64
- Administrator privileges
- A WireGuard `.conf` file
- [Wintun](https://www.wintun.net/) driver DLL (`wintun.dll`)

## Run

Portable folder layout:

```text
wisp.exe
wintun.dll
```

`wintun.dll` must be next to `wisp.exe`. The app does not download the DLL at runtime.

1. Open `wisp.exe` (UAC will ask for admin permission).
2. Select your `.conf` file.
3. Optionally enable "Save protected copy".
4. Press **Connect**.

CLI (validation/debug):

```powershell
.\wisp.exe validate --config .\example.conf
.\wisp.exe connect --config .\example.conf
```

## Build

Requires Rust (stable).

```powershell
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
cargo build --release --locked
```

The build uses `resources/wintun/wintun.dll` and copies it next to the output binary.

## Project layout

```text
src/
  main.rs         # entry point
  cli.rs          # CLI / GUI dispatch
  gui.rs          # egui UI + tray
  config.rs       # .conf parsing and validation
  tunnel.rs       # tunnel lifecycle, reconnect, attempt flow
  handshake.rs    # junk packets + handshake + DNS proof
  net.rs          # UDP/endpoint helpers
  win_net.rs      # Wintun, routes, DNS, MTU
  wfp.rs          # Windows Filtering Platform kill switch
  secure_store.rs # DPAPI-protected config storage
  journal.rs      # crash recovery journal
resources/
  wintun/         # wintun.dll + license
```

## Limitations

- Windows 10/11 x64 only.
- Full-tunnel oriented; split tunnel configs are rejected.
- Default probe port order: `443, 88, 1224, 4500, 500, 51820`.
- The kill switch uses a dynamic WFP session: no persistent rules are left behind, but an unexpected crash may still require network recovery (the app tries to clean up via its journal).
- This project does not reimplement the WireGuard protocol; it uses `boringtun`.

## Credits / licenses

- WireGuard is by Jason A. Donenfeld. "WireGuard" is a registered trademark.
- [BoringTun](https://github.com/cloudflare/boringtun) (Cloudflare) is used as the WireGuard protocol implementation.
- [Wintun](https://www.wintun.net/) (WireGuard Project) is used as the TUN driver. See `resources/wintun/LICENSE.txt`.

No source-code license has been added to this repository yet. Choose a license before publishing/distributing.
