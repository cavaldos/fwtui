use std::process::Command;

/// A port shown in the table.
#[derive(Clone, Debug)]
pub struct Port {
    pub port: String,   // "80", "5000-5010", "ssh", ...
    pub proto: String,  // tcp / udp / ""
    pub state: String,  // ALLOW / DENY / accept / drop ...
    pub source: String, // source (ufw) / note
}

/// Result of running a system command.
pub struct RunOut {
    pub ok: bool,
    pub out: String,
}

pub fn run(cmd: &str, args: &[&str]) -> RunOut {
    let out = Command::new(cmd).args(args).output();
    match out {
        Ok(o) => RunOut {
            ok: o.status.success(),
            out: format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            )
            .trim()
            .to_string(),
        },
        Err(e) => RunOut {
            ok: false,
            out: e.to_string(),
        },
    }
}

/// State-changing commands need root: prepend sudo if not running as root.
pub fn run_priv(cmd: &str, args: &[&str]) -> RunOut {
    if is_root() {
        run(cmd, args)
    } else {
        let mut all = vec![cmd];
        all.extend_from_slice(args);
        run("sudo", &all)
    }
}

fn is_root() -> bool {
    // euid == 0
    matches!(
        std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| {
                s.lines()
                    .find(|l| l.starts_with("Uid:"))
                    .map(|l| l.split_whitespace().nth(1).map(String::from))
            })
            .flatten(),
        Some(ref uid) if uid == "0"
    )
}

/// On/off state of a firewall.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Active {
    On,
    Off,
}

impl Active {
    pub fn label(self) -> &'static str {
        match self {
            Active::On => "● RUNNING",
            Active::Off => "○ STOPPED",
        }
    }
}

pub trait Firewall {
    fn name(&self) -> &'static str;
    fn installed(&self) -> bool;
    fn is_active(&self) -> Active;
    /// Port list; None if the backend does not manage ports (e.g. OpenSnitch).
    fn list_ports(&self) -> Option<Vec<Port>>;
    /// Open a port. Returns a result message.
    fn open(&self, port: &str, proto: &str) -> String;
    /// Close a port.
    fn close(&self, port: &str, proto: &str) -> String;
    /// Enable (start) the firewall.
    fn enable(&self) -> String {
        format!("Enable/disable not supported for {}", self.name())
    }
    /// Disable (stop) the firewall.
    fn disable(&self) -> String {
        format!("Enable/disable not supported for {}", self.name())
    }
    /// Backend capability note.
    fn note(&self) -> &'static str {
        ""
    }
}

// ---------- helpers ----------

fn which(bin: &str) -> bool {
    run("sh", &["-c", &format!("command -v {bin} >/dev/null 2>&1")]).ok
}

fn systemctl_active(unit: &str) -> Active {
    let r = run("systemctl", &["is-active", unit]);
    if r.ok && r.out.trim() == "active" {
        Active::On
    } else {
        Active::Off
    }
}

// ---------- firewalld ----------

pub struct Firewalld;

impl Firewall for Firewalld {
    fn name(&self) -> &'static str {
        "firewalld"
    }
    fn installed(&self) -> bool {
        which("firewall-cmd")
    }
    fn is_active(&self) -> Active {
        if run("firewall-cmd", &["--state"]).ok {
            Active::On
        } else {
            Active::Off
        }
    }
    fn list_ports(&self) -> Option<Vec<Port>> {
        let r = run("firewall-cmd", &["--list-ports"]);
        if !r.ok {
            return None;
        }
        let mut ports = Vec::new();
        for tok in r.out.split_whitespace() {
            // "80/tcp", "5000-5010/udp"
            let (p, proto) = match tok.split_once('/') {
                Some(x) => x,
                None => (tok, ""),
            };
            ports.push(Port {
                port: p.to_string(),
                proto: proto.to_string(),
                state: "OPEN".into(),
                source: "firewalld zone".into(),
            });
        }
        Some(ports)
    }
    fn open(&self, port: &str, proto: &str) -> String {
        let spec = format!("{port}/{proto}");
        let a = run_priv(
            "firewall-cmd",
            &["--permanent", &format!("--add-port={spec}")],
        );
        let r = run_priv("firewall-cmd", &["--reload"]);
        if a.ok && r.ok {
            format!("Opened {spec}")
        } else {
            format!("Error: {}", a.out)
        }
    }
    fn close(&self, port: &str, proto: &str) -> String {
        let spec = format!("{port}/{proto}");
        let a = run_priv(
            "firewall-cmd",
            &["--permanent", &format!("--remove-port={spec}")],
        );
        let r = run_priv("firewall-cmd", &["--reload"]);
        if a.ok && r.ok {
            format!("Closed {spec}")
        } else {
            format!("Error: {}", a.out)
        }
    }
    fn enable(&self) -> String {
        let r = run_priv("systemctl", &["start", "firewalld"]);
        if r.ok {
            "firewalld started".into()
        } else {
            format!("Error: {}", r.out)
        }
    }
    fn disable(&self) -> String {
        let r = run_priv("systemctl", &["stop", "firewalld"]);
        if r.ok {
            "firewalld stopped".into()
        } else {
            format!("Error: {}", r.out)
        }
    }
}

// ---------- ufw ----------

pub struct Ufw;

impl Firewall for Ufw {
    fn name(&self) -> &'static str {
        "ufw"
    }
    fn installed(&self) -> bool {
        which("ufw")
    }
    fn is_active(&self) -> Active {
        let r = run("ufw", &["status"]);
        if r.ok && r.out.to_lowercase().contains("status: active") {
            Active::On
        } else {
            Active::Off
        }
    }
    fn list_ports(&self) -> Option<Vec<Port>> {
        let r = run("ufw", &["status"]);
        if !r.ok {
            return None;
        }
        let mut ports = Vec::new();
        for line in r.out.lines().skip(3) {
            // "80/tcp                     ALLOW       Anywhere"
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 2 {
                continue;
            }
            let (p, proto) = match cols[0].split_once('/') {
                Some(x) => x,
                None => (cols[0], ""),
            };
            let source = cols.get(2).unwrap_or(&"").to_string();
            ports.push(Port {
                port: p.to_string(),
                proto: proto.to_string(),
                state: cols[1].to_string(),
                source,
            });
        }
        Some(ports)
    }
    fn open(&self, port: &str, proto: &str) -> String {
        let spec = format!("{port}/{proto}");
        let a = run_priv("ufw", &["allow", &spec]);
        if a.ok {
            format!("Opened {spec}")
        } else {
            format!("Error: {}", a.out)
        }
    }
    fn close(&self, port: &str, proto: &str) -> String {
        let spec = format!("{port}/{proto}");
        let a = run_priv("ufw", &["delete", "allow", &spec]);
        if a.ok {
            format!("Closed {spec}")
        } else {
            format!("Error: {}", a.out)
        }
    }
    fn enable(&self) -> String {
        let r = run_priv("ufw", &["--force", "enable"]);
        if r.ok {
            "ufw enabled".into()
        } else {
            format!("Error: {}", r.out)
        }
    }
    fn disable(&self) -> String {
        let r = run_priv("ufw", &["disable"]);
        if r.ok {
            "ufw disabled".into()
        } else {
            format!("Error: {}", r.out)
        }
    }
}

// ---------- nftables ----------

pub struct Nftables;

impl Nftables {
    /// Add an accept rule to the input chain of an existing family (inet -> ip -> ip6).
    fn add_rule(&self, port: &str, proto: &str) -> RunOut {
        for (table, chain) in [
            ("inet filter", "input"),
            ("ip filter", "INPUT"),
            ("ip6 filter", "INPUT"),
        ] {
            let (fam, tbl) = table.split_once(' ').unwrap();
            let r = run_priv(
                "nft",
                &[
                    "add",
                    "rule",
                    fam,
                    tbl,
                    chain,
                    &format!("{proto} dport {port} accept"),
                ],
            );
            if r.ok {
                return r;
            }
        }
        RunOut {
            ok: false,
            out: "No suitable chain found (inet/ip filter input)".into(),
        }
    }
    /// Delete the rule containing "dport PORT" from the chain, found via its handle (`nft -a`).
    fn del_rule(&self, port: &str, proto: &str) -> RunOut {
        for (table, chain) in [
            ("inet filter", "input"),
            ("ip filter", "INPUT"),
            ("ip6 filter", "INPUT"),
        ] {
            let (fam, tbl) = table.split_once(' ').unwrap();
            let list = run_priv("nft", &["-a", "list", "chain", fam, tbl, chain]);
            if !list.ok {
                continue;
            }
            for line in list.out.lines() {
                if line.contains(&format!("{proto} dport {port}")) && line.contains("# handle ") {
                    let handle = line.split("# handle ").nth(1).unwrap_or("").trim();
                    let r = run_priv(
                        "nft",
                        &["delete", "rule", fam, tbl, chain, "handle", handle],
                    );
                    if r.ok {
                        return r;
                    }
                }
            }
        }
        RunOut {
            ok: false,
            out: format!("No rule {proto} dport {port} found to delete"),
        }
    }
}

impl Firewall for Nftables {
    fn name(&self) -> &'static str {
        "nftables"
    }
    fn installed(&self) -> bool {
        which("nft")
    }
    fn is_active(&self) -> Active {
        // Running if the service is active OR the ruleset has rules.
        if systemctl_active("nftables") == Active::On {
            return Active::On;
        }
        let r = run_priv("nft", &["list", "ruleset"]);
        if r.ok && !r.out.trim().is_empty() {
            Active::On
        } else {
            Active::Off
        }
    }
    fn list_ports(&self) -> Option<Vec<Port>> {
        let r = run_priv("nft", &["list", "ruleset"]);
        if !r.ok {
            return None;
        }
        let mut ports = Vec::new();
        for line in r.out.lines() {
            let proto = if line.contains("tcp dport") {
                "tcp"
            } else if line.contains("udp dport") {
                "udp"
            } else {
                continue;
            };
            let Some(idx) = line.find(&format!("{proto} dport ")) else {
                continue;
            };
            let rest = &line[idx + proto.len() + " dport ".len()..];
            let port = rest.split_whitespace().next().unwrap_or("");
            if port.is_empty() {
                continue;
            }
            let state = if line.contains("accept") {
                "OPEN"
            } else {
                "OTHER"
            };
            ports.push(Port {
                port: port.to_string(),
                proto: proto.to_string(),
                state: state.into(),
                source: "nft ruleset".into(),
            });
        }
        Some(ports)
    }
    fn open(&self, port: &str, proto: &str) -> String {
        let r = self.add_rule(port, proto);
        if r.ok {
            format!("Opened {port}/{proto}")
        } else {
            format!("Error: {}", r.out)
        }
    }
    fn close(&self, port: &str, proto: &str) -> String {
        let r = self.del_rule(port, proto);
        if r.ok {
            format!("Closed {port}/{proto}")
        } else {
            format!("Error: {}", r.out)
        }
    }
    fn enable(&self) -> String {
        let r = run_priv("systemctl", &["start", "nftables"]);
        if r.ok {
            "nftables started".into()
        } else {
            format!("Error: {}", r.out)
        }
    }
    fn disable(&self) -> String {
        let r = run_priv("systemctl", &["stop", "nftables"]);
        if r.ok {
            "nftables stopped".into()
        } else {
            format!("Error: {}", r.out)
        }
    }
    fn note(&self) -> &'static str {
        "Manually added rules are lost on reboot (persist via /etc/nftables.conf)"
    }
}

// ---------- iptables ----------

pub struct Iptables;

impl Firewall for Iptables {
    fn name(&self) -> &'static str {
        "iptables"
    }
    fn installed(&self) -> bool {
        which("iptables")
    }
    fn is_active(&self) -> Active {
        let r = run_priv("iptables", &["-S", "INPUT"]);
        if r.ok {
            Active::On
        } else {
            Active::Off
        }
    }
    fn list_ports(&self) -> Option<Vec<Port>> {
        let r = run_priv("iptables", &["-S", "INPUT"]);
        if !r.ok {
            return None;
        }
        let mut ports = Vec::new();
        for line in r.out.lines() {
            if !line.contains("--dport") {
                continue;
            }
            let proto = if line.contains("-p tcp") {
                "tcp"
            } else if line.contains("-p udp") {
                "udp"
            } else {
                ""
            };
            let port = line
                .split("--dport")
                .nth(1)
                .and_then(|s| s.split_whitespace().next())
                .unwrap_or("");
            if port.is_empty() {
                continue;
            }
            let state = if line.contains("-j ACCEPT") {
                "OPEN"
            } else {
                "OTHER"
            };
            ports.push(Port {
                port: port.to_string(),
                proto: proto.to_string(),
                state: state.into(),
                source: "INPUT chain".into(),
            });
        }
        Some(ports)
    }
    fn open(&self, port: &str, proto: &str) -> String {
        let r = run_priv(
            "iptables",
            &["-A", "INPUT", "-p", proto, "--dport", port, "-j", "ACCEPT"],
        );
        if r.ok {
            format!("Opened {port}/{proto}")
        } else {
            format!("Error: {}", r.out)
        }
    }
    fn close(&self, port: &str, proto: &str) -> String {
        let r = run_priv(
            "iptables",
            &["-D", "INPUT", "-p", proto, "--dport", port, "-j", "ACCEPT"],
        );
        if r.ok {
            format!("Closed {port}/{proto}")
        } else {
            format!("Error: {}", r.out)
        }
    }
    fn note(&self) -> &'static str {
        "Manually added rules are lost on reboot (iptables-persistent needed)"
    }
}

// ---------- OpenSnitch (application firewall, does not manage ports) ----------

pub struct OpenSnitch;

impl Firewall for OpenSnitch {
    fn name(&self) -> &'static str {
        "OpenSnitch"
    }
    fn installed(&self) -> bool {
        which("opensnitch-ui")
            || which("opensnitchd")
            || systemctl_active("opensnitch") == Active::On
    }
    fn is_active(&self) -> Active {
        systemctl_active("opensnitch")
    }
    fn list_ports(&self) -> Option<Vec<Port>> {
        None // OpenSnitch filters by application, not by port
    }
    fn open(&self, _: &str, _: &str) -> String {
        "OpenSnitch does not manage ports — use opensnitch-ui to manage applications".into()
    }
    fn close(&self, _: &str, _: &str) -> String {
        "OpenSnitch does not manage ports — use opensnitch-ui to manage applications".into()
    }
    fn enable(&self) -> String {
        let r = run_priv("systemctl", &["start", "opensnitch"]);
        if r.ok {
            "opensnitch started".into()
        } else {
            format!("Error: {}", r.out)
        }
    }
    fn disable(&self) -> String {
        let r = run_priv("systemctl", &["stop", "opensnitch"]);
        if r.ok {
            "opensnitch stopped".into()
        } else {
            format!("Error: {}", r.out)
        }
    }
    fn note(&self) -> &'static str {
        "Application firewall — service status only"
    }
}

// ---------- registry ----------

pub fn all_firewalls() -> Vec<Box<dyn Firewall>> {
    vec![
        Box::new(Firewalld),
        Box::new(Ufw),
        Box::new(Nftables),
        Box::new(Iptables),
        Box::new(OpenSnitch),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_missing_binary() {
        let r = run("totally-not-a-binary-xyz", &[]);
        assert!(!r.ok);
    }

    #[test]
    fn all_firewalls_construct() {
        let fws = all_firewalls();
        assert_eq!(fws.len(), 5);
    }
}
