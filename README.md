# fwtui — TUI firewall manager

A TUI firewall manager for Linux, written in Rust (ratatui).

## Features

- **Auto-detects** 5 firewalls: `firewalld`, `ufw`, `nftables`, `iptables`, `OpenSnitch`
- Shows **RUNNING / STOPPED** state for each detected firewall
- Lists the **open ports** of the running firewall
- **Open a port** (`o`): enter a port (e.g. `8080` or a range `5000-5010`), pick tcp/udp
- **Close a port** (`x`): removes the rule for the selected port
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
| `o` | Open a port (enter port + pick protocol, `Tab` switches, `Enter` confirms) |
| `x` | Close the selected port |
| `r` | Rescan state |
| `q` / `Ctrl+C` | Quit |

## How it works

| Firewall | Check state | List ports | Open | Close |
|----------|-------------|------------|------|-------|
| firewalld | `firewall-cmd --state` | `--list-ports` | `--add-port` (permanent + reload) | `--remove-port` |
| ufw | `ufw status` | parse `ufw status` | `ufw allow` | `ufw delete allow` |
| nftables | `systemctl is-active nftables` / ruleset | parse `nft list ruleset` | `nft add rule` | delete via handle (`nft -a`) |
| iptables | `iptables -S INPUT` | parse `-S INPUT` | `iptables -A INPUT ... ACCEPT` | `iptables -D` |
| OpenSnitch | `systemctl is-active opensnitch` | — | — | — |

Note: rules added directly to nftables/iptables are **lost on reboot** — persist them via `/etc/nftables.conf` or `iptables-persistent` (firewalld and ufw persist automatically).
