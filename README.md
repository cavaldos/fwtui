# fwtui — TUI firewall manager

A TUI firewall manager for Linux, written in Rust (ratatui).

## Features

- **Auto-detects** 5 firewalls: `firewalld`, `ufw`, `nftables`, `iptables`, `OpenSnitch`
- Shows **RUNNING / STOPPED** state for each detected firewall
- Lists the **open ports** of the running firewall
- **Open a port** (`o`): enter a port (e.g. `8080` or a range `5000-5010`), pick tcp/udp
- **Close a port** (`x`): removes the rule for the selected port
- **Search** (`/`): live-filter the port list (Esc clears the filter)
- **Sort** (`1-4`): by port / proto / state / source, `s` toggles asc/desc
- **Mouse**: click to select a firewall or port, scroll wheel to navigate
- **Enable / disable firewall** (`e` / `d`): starts/stops the service (ufw uses `ufw enable/disable`, others via systemctl)
- Rescan state (`r`)

OpenSnitch is an *application* firewall, not a port firewall — the app only shows its service state.

## Build

```bash
cargo build --release
# binary: target/release/fwtui
```

## Run on Linux

Managing rules requires root — run with `sudo` (or a sudo-capable user; the app prepends `sudo` to state-changing commands itself):

```bash
sudo ./target/release/fwtui
```

or simply:

```bash
./run.sh
```

> Without root you can still browse most of the state, but opening/closing ports will report an error in the message line at the bottom.

## Keybindings

| Key | Action |
|-----|--------|
| `↑/↓` or `j/k` | Select firewall |
| `Tab` / `Shift+Tab` or `J/K` | Select port |
| Mouse click | Select firewall / port |
| Mouse scroll | Move selection |
| `/` | Search (live-filter ports, Esc clears) |
| `1-4` | Sort by Port / Proto / State / Source |
| `s` | Toggle sort asc/desc |
| `o` | Open a port (enter port + pick protocol, `Tab` switches, `Enter` confirms) |
| `x` | Close the selected port |
| `e` | Enable (start) the selected firewall |
| `d` | Disable (stop) the selected firewall |
| `r` | Rescan state |
| `q` / `Ctrl+C` | Quit |

## How it works

| Firewall | Check state | List ports | Open | Close | Enable / Disable |
|----------|-------------|------------|------|-------|------------------|
| firewalld | `firewall-cmd --state` | `--list-ports` | `--add-port` (permanent + reload) | `--remove-port` | `systemctl start/stop firewalld` |
| ufw | `ufw status` | parse `ufw status` | `ufw allow` | `ufw delete allow` | `ufw --force enable` / `ufw disable` |
| nftables | `systemctl is-active nftables` / ruleset | parse `nft list ruleset` | `nft add rule` | delete via handle (`nft -a`) | `systemctl start/stop nftables` |
| iptables | `iptables -S INPUT` | parse `-S INPUT` | `iptables -A INPUT ... ACCEPT` | `iptables -D` | — (rule tool, no service) |
| OpenSnitch | `systemctl is-active opensnitch` | — | — | — | `systemctl start/stop opensnitch` |

Note: rules added directly to nftables/iptables are **lost on reboot** — persist them via `/etc/nftables.conf` or `iptables-persistent` (firewalld and ufw persist automatically).
