//! Server list responses, including the format used before Minecraft 1.7.

use crate::backend::plain;
use crate::config::Config;
use crate::conn::{Conn, MAX_FRAME};
use crate::login::{uuid_str, LIMIT};
use crate::wire::*;
use crate::{log, proto, Shared};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::time::timeout;

/// Where the client says it is connecting to.
pub struct Target<'a> {
    pub version: i32,
    pub host: &'a str,
    pub port: u16,
}

pub async fn serve(sh: &Shared, cfg: &Config, c: &mut Conn, to: Target<'_>, ip: &str) -> Res<()> {
    let until = Instant::now() + Duration::from_secs(10);
    // At most one status request and one ping.
    for _ in 0..2 {
        let left = until.saturating_duration_since(Instant::now());
        let pkt = timeout(left, c.recv(LIMIT)).await.map_err(|_| "timeout")??;
        match pkt.first() {
            Some(0) => {
                if cfg.show_pings {
                    log!("{} がサーバー一覧を確認 ({})", cfg.shown_ip(ip), to.host);
                }
                let mut p = vec![0];
                put_str(&mut p, &response(sh, cfg, &to).await.to_string());
                c.send(&p);
            }
            Some(1) if pkt.len() == 9 => c.send(&pkt),
            _ => return Err("unexpected packet".into()),
        }
        c.flush().await?;
    }
    Ok(())
}

async fn response(sh: &Shared, cfg: &Config, to: &Target<'_>) -> Value {
    let mut v = own(sh, cfg, to.version);
    let pass = &cfg.passthrough;
    if pass.any() {
        for name in cfg.first_servers(to.host) {
            let Some(b) = backend_status(sh, cfg, name, to).await else { continue };
            for (on, keys) in [
                (pass.version, &["version"][..]),
                (pass.players, &["players"]),
                (pass.description, &["description"]),
                (pass.favicon, &["favicon"]),
                (pass.modinfo, &["modinfo", "forgeData", "isModded"]),
            ] {
                for k in keys.iter().filter(|_| on) {
                    if let Some(x) = b.get(*k) {
                        v[*k] = x.clone();
                    }
                }
            }
            break;
        }
    }
    v
}

fn own(sh: &Shared, cfg: &Config, version: i32) -> Value {
    let players = sh.players();
    let mut v = json!({
        "version": {
            "name": format!("Velocity in Rust {}", proto::RANGE),
            // An unknown client gets a different number and shows "incompatible".
            "protocol": proto::find(version).map_or(proto::LATEST, |p| p.version),
        },
        "players": { "max": cfg.show_max_players, "online": players.len() },
        "description": cfg.motd,
    });
    if cfg.sample_players {
        let sample = players.values().take(12).map(|p| json!({ "name": &*p.name, "id": uuid_str(p.uuid) }));
        v["players"]["sample"] = sample.collect();
    }
    if let Some(f) = &cfg.favicon {
        v["favicon"] = json!(f);
    }
    if cfg.announce_forge {
        v["modinfo"] = json!({ "type": "FML", "modList": [] });
    }
    v
}

/// Status of a backend, remembered for a few seconds so that many pings to the
/// proxy do not become many connections to the backend.
async fn backend_status(sh: &Shared, cfg: &Config, name: &Arc<str>, to: &Target<'_>) -> Option<Arc<Value>> {
    let version = proto::find(to.version).map_or(proto::LATEST, |p| p.version);
    let key = (name.clone(), version);
    {
        let mut cache = sh.pings();
        if let Some((at, v)) = cache.get_mut(&key) {
            if at.elapsed() < Duration::from_secs(3) {
                return v.clone();
            }
            *at = Instant::now(); // others keep using the old value meanwhile
        }
    }
    let limit = cfg.connect_timeout.min(Duration::from_secs(3));
    let v = timeout(limit, ask(cfg.servers.get(name)?, version, to)).await.ok().and_then(Res::ok).map(Arc::new);
    sh.pings().insert(key, (Instant::now(), v.clone()));
    v
}

async fn ask(addr: &str, version: i32, to: &Target<'_>) -> Res<Value> {
    let mut c = Conn::new(TcpStream::connect(addr).await.map_err(|e| e.to_string())?);
    let mut p = vec![0];
    put_varint(&mut p, version);
    put_str(&mut p, to.host);
    p.extend_from_slice(&to.port.to_be_bytes());
    p.push(1);
    c.send(&p);
    c.send(&[0]);
    c.flush().await?;
    let pkt = c.recv(MAX_FRAME).await?;
    let mut r = Reader(&pkt);
    if r.varint()? != 0 {
        return Err("unexpected packet".into());
    }
    serde_json::from_str(r.str(MAX_FRAME)?).map_err(|e| e.to_string())
}

/// Detects a server list ping of Minecraft 1.6 or older.
///
/// A modern handshake of 254 bytes also starts with `FE 01`, but then its
/// packet id 0 follows.
pub fn is_legacy(first: &[u8]) -> bool {
    matches!(first, [0xfe] | [0xfe, 0x01] | [0xfe, 0x01, 0xfa, ..])
}

pub fn legacy_response(sh: &Shared, cfg: &Config, request: &[u8]) -> Vec<u8> {
    let motd = plain(&cfg.motd).lines().next().unwrap_or("").replace(['§', '\0'], "");
    let (online, max) = (sh.players().len(), cfg.show_max_players);
    let s = match request.len() {
        1 => format!("{motd}§{online}§{max}"),
        _ => format!("§1\0127\0{}\0{motd}\0{online}\0{max}", proto::RANGE),
    };
    let units: Vec<u16> = s.encode_utf16().collect();
    let mut out = vec![0xff];
    out.extend_from_slice(&(units.len() as u16).to_be_bytes());
    out.extend(units.iter().flat_map(|u| u.to_be_bytes()));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_ping_is_not_confused_with_a_handshake() {
        assert!(is_legacy(&[0xfe]) && is_legacy(&[0xfe, 1]) && is_legacy(&[0xfe, 1, 0xfa, 0]));
        assert!(!is_legacy(&[0xfe, 1, 0]) && !is_legacy(&[16, 0]) && !is_legacy(&[]));
    }
}
