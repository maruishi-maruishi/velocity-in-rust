//! Configuration. Uses the same file name and keys as the original
//! Velocity, so an existing file can be reused; keys that do not apply here are ignored.

use crate::wire::Res;
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use toml::{Table, Value};

pub struct Config {
    pub bind: String,
    pub motd: serde_json::Value,
    pub show_max_players: i64,
    pub online_mode: bool,
    pub block_proxies: bool,
    pub forwarding: Forwarding,
    pub servers: BTreeMap<Arc<str>, String>,
    pub try_order: Vec<Arc<str>>,
    pub forced_hosts: HashMap<String, Vec<Arc<str>>>,
    pub compression: Option<usize>,
    pub compression_level: i32,
    pub login_ratelimit: Duration,
    pub connect_timeout: Duration,
    pub read_timeout: Duration,
    pub threads: usize,
    pub bungee_channel: bool,
    pub session_server: String,
    pub favicon: Option<String>,
    pub announce_forge: bool,
    pub kick_existing: bool,
    pub sample_players: bool,
    pub passthrough: Passthrough,
    log_ips: bool,
    pub log_connections: bool,
    pub log_commands: bool,
    pub show_pings: bool,
    pub haproxy: bool,
    pub fast_open: bool,
    pub reuse_port: bool,
    pub failover: bool,
    pub announce_commands: bool,
    pub accepts_transfers: bool,
    pub limits: Limits,
    pub command_rate: Rate,
    pub forward_limited_commands: bool,
    pub tab_rate: Rate,
    /// UDP port and the map name to report.
    pub query: Option<(u16, String)>,
    /// Lower-case names or UUIDs.
    admins: Vec<String>,
    pub server_command_for_all: bool,
}

/// How a player's identity is passed to the backend servers.
#[derive(PartialEq)]
pub enum Forwarding {
    None,
    /// BungeeCord format, in the handshake.
    Legacy,
    /// Like `Legacy`, plus a secret token.
    BungeeGuard(String),
    /// Signed with the secret.
    Modern(Vec<u8>),
}

/// Parts of the server list response that come from a backend server.
#[derive(Default)]
pub struct Passthrough {
    pub version: bool,
    pub players: bool,
    pub description: bool,
    pub favicon: bool,
    pub modinfo: bool,
}

impl Passthrough {
    pub fn any(&self) -> bool {
        self.version || self.players || self.description || self.favicon || self.modinfo
    }
}

/// What one client may send on average: packets, bytes, decompressed bytes
/// per second. Zero or less means unlimited.
pub struct Limits {
    pub seconds: f64,
    pub rates: [i64; 3],
}

pub struct Rate {
    pub gap: Duration,
    /// Kick after this many events in a row that came too early; 0 is never.
    pub kick_after: i64,
}

pub const DEFAULT: &str = include_str!("../velocity.example.toml");

impl Config {
    /// The address as it may appear in the log.
    pub fn shown_ip<'a>(&self, ip: &'a str) -> &'a str {
        if self.log_ips { ip } else { "IP非表示" }
    }

    /// Servers to try for a player who used this address to connect.
    pub fn first_servers(&self, host: &str) -> &[Arc<str>] {
        let host = host.split('\0').next().unwrap_or("").trim_end_matches('.').to_lowercase();
        self.forced_hosts.get(&host).unwrap_or(&self.try_order)
    }

    pub fn is_admin(&self, name: &str, uuid: &str) -> bool {
        self.admins.iter().any(|a| *a == name.to_lowercase() || a == uuid)
    }

    /// Settings that differ but only take effect after a restart.
    pub fn needs_restart(&self, new: &Config) -> Option<String> {
        let changed = [
            ("bind", self.bind != new.bind),
            ("threads", self.threads != new.threads),
            ("compression-level", self.compression_level != new.compression_level),
            ("tcp-fast-open", self.fast_open != new.fast_open),
            ("enable-reuse-port", self.reuse_port != new.reuse_port),
            ("query", self.query != new.query),
        ];
        let keys: Vec<_> = changed.iter().filter(|c| c.1).map(|c| c.0).collect();
        (!keys.is_empty()).then(|| keys.join(", "))
    }

    pub fn load(path: &Path) -> Res<Config> {
        let s = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::parse(&s, path.parent().unwrap_or(Path::new("")))
    }

    pub fn parse(s: &str, dir: &Path) -> Res<Config> {
        let root: Table = s.trim_start_matches('\u{feff}').parse().map_err(|e| format!("設定ファイルの書式エラー: {e}"))?;
        let empty = Table::new();
        let section = |k: &str| root.get(k).and_then(Value::as_table).unwrap_or(&empty);
        let adv = section("advanced");

        let mut servers = BTreeMap::new();
        let mut try_order = vec![];
        for (k, v) in section("servers") {
            if k == "try" {
                try_order = names(v)?;
            } else {
                servers.insert(Arc::from(k.as_str()), v.as_str().ok_or(format!("servers.{k} は文字列にしてください"))?.to_string());
            }
        }
        let mut forced_hosts = HashMap::new();
        for (k, v) in section("forced-hosts") {
            forced_hosts.insert(k.to_lowercase(), names(v)?);
        }
        if try_order.is_empty() {
            return Err("[servers] の try に、最初に入るサーバーを書いてください".into());
        }
        if let Some(n) = try_order.iter().chain(forced_hosts.values().flatten()).find(|n| !servers.contains_key(*n)) {
            return Err(format!("サーバー「{n}」が [servers] にありません"));
        }

        let secret = || load_secret(&dir.join(str(&root, "forwarding-secret-file", "forwarding.secret")?));
        let forwarding = match str(&root, "player-info-forwarding-mode", "modern")?.to_lowercase().as_str() {
            "none" => Forwarding::None,
            "legacy" => Forwarding::Legacy,
            "bungeeguard" => Forwarding::BungeeGuard(String::from_utf8(secret()?).map_err(|e| e.to_string())?),
            "modern" => Forwarding::Modern(secret()?),
            m => return Err(format!("player-info-forwarding-mode \"{m}\" はありません (modern, bungeeguard, legacy, none)")),
        };
        let pass = match root.get("ping-passthrough") {
            // Older Velocity versions have one word instead of a section.
            Some(Value::String(s)) => match s.to_lowercase().as_str() {
                "disabled" => Passthrough::default(),
                "mods" => Passthrough { modinfo: true, ..Default::default() },
                "description" => Passthrough { description: true, favicon: true, ..Default::default() },
                "all" => Passthrough { version: true, players: true, description: true, favicon: true, modinfo: true },
                _ => return Err(format!("ping-passthrough \"{s}\" はありません")),
            },
            _ => {
                let on = |k| bool(section("ping-passthrough"), k, false);
                Passthrough {
                    version: on("version")?,
                    players: on("players")?,
                    description: on("description")?,
                    favicon: on("favicon")?,
                    modinfo: on("modinfo")?,
                }
            }
        };
        let (limiter, query, own) = (section("packet-limiter"), section("query"), section("commands"));
        let admins = own.get("admins").map_or(Ok(vec![]), names)?;
        let ms = |k, d| int(adv, k, d).map(|v| Duration::from_millis(v.max(0) as u64));
        Ok(Config {
            bind: str(&root, "bind", "0.0.0.0:25565")?,
            motd: crate::motd::parse(&str(&root, "motd", "Velocity in Rust")?),
            show_max_players: int(&root, "show-max-players", 100)?,
            online_mode: bool(&root, "online-mode", true)?,
            block_proxies: bool(&root, "prevent-client-proxy-connections", false)?,
            forwarding,
            servers,
            try_order,
            forced_hosts,
            compression: usize::try_from(int(adv, "compression-threshold", 256)?).ok(),
            compression_level: match int(adv, "compression-level", -1)? {
                n @ 1..=12 => n as i32,
                _ => 1,
            },
            login_ratelimit: ms("login-ratelimit", 3000)?,
            connect_timeout: ms("connection-timeout", 5000)?,
            read_timeout: ms("read-timeout", 30000)?,
            bungee_channel: bool(adv, "bungee-plugin-message-channel", true)?,
            threads: int(adv, "threads", 0)?.max(0) as usize,
            announce_forge: bool(&root, "announce-forge", false)?,
            kick_existing: bool(&root, "kick-existing-players", true)?,
            sample_players: bool(&root, "sample-players-in-ping", false)?,
            passthrough: pass,
            log_ips: bool(&root, "enable-player-address-logging", true)?,
            log_connections: bool(adv, "log-player-connections", true)?,
            log_commands: bool(adv, "log-command-executions", false)?,
            show_pings: bool(adv, "show-ping-requests", false)?,
            haproxy: bool(adv, "haproxy-protocol", false)?,
            fast_open: bool(adv, "tcp-fast-open", false)?,
            reuse_port: bool(adv, "enable-reuse-port", false)?,
            failover: bool(adv, "failover-on-unexpected-server-disconnect", true)?,
            announce_commands: bool(adv, "announce-proxy-commands", true)?,
            accepts_transfers: bool(adv, "accepts-transfers", false)?,
            limits: Limits {
                seconds: int(limiter, "interval", 7)?.max(1) as f64,
                rates: [
                    int(limiter, "packets-per-second", -1)?,
                    int(limiter, "bytes-per-second", -1)?,
                    int(limiter, "decompressed-bytes-per-second", 5 << 20)?,
                ],
            },
            command_rate: Rate { gap: ms("command-rate-limit", 50)?, kick_after: int(adv, "kick-after-rate-limited-commands", 0)? },
            forward_limited_commands: bool(adv, "forward-commands-if-rate-limited", true)?,
            tab_rate: Rate { gap: ms("tab-complete-rate-limit", 10)?, kick_after: int(adv, "kick-after-rate-limited-tab-completes", 0)? },
            query: match bool(query, "enabled", false)? {
                true => {
                    let port = int(query, "port", 25565)?;
                    Some((u16::try_from(port).map_err(|_| "query の port が正しくありません")?, str(query, "map", "Velocity")?))
                }
                false => None,
            },
            admins: admins.iter().map(|a| a.to_lowercase()).collect(),
            server_command_for_all: bool(own, "server-command-for-all", true)?,
            session_server: str(adv, "session-server", "https://sessionserver.mojang.com/session/minecraft/hasJoined")?,
            favicon: std::fs::read(dir.join("server-icon.png")).ok().map(|b| format!("data:image/png;base64,{}", base64(&b))),
        })
    }
}

fn str(t: &Table, k: &str, default: &str) -> Res<String> {
    match t.get(k) {
        None => Ok(default.into()),
        Some(v) => v.as_str().map(Into::into).ok_or(format!("{k} は文字列にしてください")),
    }
}

fn int(t: &Table, k: &str, default: i64) -> Res<i64> {
    match t.get(k) {
        None => Ok(default),
        Some(v) => v.as_integer().ok_or(format!("{k} は整数にしてください")),
    }
}

fn bool(t: &Table, k: &str, default: bool) -> Res<bool> {
    match t.get(k) {
        None => Ok(default),
        Some(v) => v.as_bool().ok_or(format!("{k} は true か false にしてください")),
    }
}

fn names(v: &Value) -> Res<Vec<Arc<str>>> {
    v.as_array()
        .and_then(|a| a.iter().map(|x| x.as_str().map(Arc::from)).collect())
        .ok_or("サーバー名の一覧は [\"lobby\"] の形で書いてください".into())
}

fn load_secret(path: &Path) -> Res<Vec<u8>> {
    use rand::Rng;
    if let Some(s) = std::env::var("VELOCITY_FORWARDING_SECRET").ok().filter(|s| !s.trim().is_empty()) {
        return Ok(s.trim().as_bytes().to_vec());
    }
    if !path.exists() {
        let s: String = rand::rngs::OsRng.sample_iter(rand::distributions::Alphanumeric).take(32).map(char::from).collect();
        std::fs::write(path, s).map_err(|e| format!("{}: {e}", path.display()))?;
        crate::log!("転送用の秘密キーを作成しました: {}", path.display());
    }
    let s = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    match s.trim() {
        "" => Err(format!("{} が空です", path.display())),
        s => Ok(s.as_bytes().to_vec()),
    }
}

fn base64(b: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let v = (0..3).fold(0u32, |v, i| v << 8 | *c.get(i).unwrap_or(&0) as u32);
        for i in 0..4 {
            s.push(if i <= c.len() { T[(v >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_valid() {
        let s = DEFAULT.replace("\"modern\"", "\"none\"");
        let c = Config::parse(&s, Path::new("")).unwrap();
        assert!(c.online_mode && c.compression == Some(256));
        assert_eq!(&*c.try_order[0], "lobby");
    }

    #[test]
    fn unknown_server_is_an_error() {
        let s = "player-info-forwarding-mode='none'\n[servers]\na='x:1'\ntry=['b']";
        assert!(Config::parse(s, Path::new("")).is_err());
    }

    #[test]
    fn optional_sections() {
        let base = "player-info-forwarding-mode='LEGACY'\nPASS\n[servers]\na='x:1'\ntry=['a']\n";
        let parse = |s: &str| Config::parse(s, Path::new(""));
        let c = parse(&base.replace("PASS", "ping-passthrough='description'")).unwrap();
        assert!(c.forwarding == Forwarding::Legacy && c.passthrough.favicon && !c.passthrough.players);
        assert!(parse(&base.replace("PASS", "ping-passthrough='x'")).is_err());
        let more = "[ping-passthrough]\nplayers=true\n[query]\nenabled=true\n[commands]\nadmins=['Alice']\n[forced-hosts]\n'A.b'=['a']";
        let c = parse(&(base.replace("PASS", "") + more)).unwrap();
        assert!(c.passthrough.players && !c.passthrough.version && c.query == Some((25565, "Velocity".into())));
        assert!(c.is_admin("alice", "") && !c.is_admin("bob", ""));
        assert_eq!(c.first_servers("a.B.\0FML")[0], "a".into());
        assert_eq!(c.needs_restart(&parse(&base.replace("PASS", "bind='y:1'")).unwrap()).unwrap(), "bind, query");
    }

    #[test]
    fn base64_padding() {
        assert_eq!(["M", "Ma", "Man"].map(|s| base64(s.as_bytes())), ["TQ==", "TWE=", "TWFu"]);
    }
}
