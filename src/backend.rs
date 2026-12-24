//! Connecting and logging in to a backend server.

use crate::config::{Config, Forwarding};
use crate::conn::{Conn, MAX_FRAME};
use crate::crypto::hmac_sha256;
use crate::login::{uuid_str, Profile};
use crate::proto::Proto;
use crate::wire::*;
use crate::Shared;
use serde_json::Value;
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio::time::timeout;

/// What the proxy needs to know about a player to log them in anywhere.
pub struct PlayerInfo {
    pub proto: &'static Proto,
    pub profile: Profile,
    pub host: String,
    pub port: u16,
    pub ip: String,
    pub client_port: u16,
    /// Mojang confirmed who this is.
    pub verified: bool,
}

/// A backend that accepted the player and waits for the configuration phase.
pub struct Backend {
    pub name: Arc<str>,
    pub conn: Conn,
    /// Threshold that takes effect after the login acknowledgement (26.4.1+).
    late_comp: Option<usize>,
    /// The client has not switched to this server yet.
    pub hold: bool,
}

impl Backend {
    /// Enters the configuration phase and replays what the client only says once.
    pub fn begin(&mut self, proto: &Proto, client_info: Option<&[u8]>, brand: Option<&[u8]>) {
        self.conn.send(&[3]); // login acknowledged
        if self.late_comp.is_some() {
            self.conn.comp = self.late_comp;
        }
        for (id, body) in [(proto.cfg_custom_payload_s(), brand), (crate::proto::CFG_CLIENT_INFO, client_info)] {
            if let Some(body) = body {
                let mut p = Vec::with_capacity(body.len() + 1);
                put_varint(&mut p, id);
                p.extend_from_slice(body);
                self.conn.send(&p);
            }
        }
        self.conn.last_read = std::time::Instant::now();
        self.hold = false;
    }
}

/// Tries the servers in order and returns the first that lets the player in.
pub async fn connect_any(sh: Arc<Shared>, who: Arc<PlayerInfo>, names: Vec<Arc<str>>) -> Result<Backend, Value> {
    let mut err = text("接続できるサーバーがありません", "red");
    let cfg = sh.cfg();
    for name in names {
        let r = timeout(cfg.connect_timeout * 2, connect(&cfg, &who, &name)).await;
        match r.unwrap_or_else(|_| Err(text("サーバーの応答がありません", "red"))) {
            Ok(b) => return Ok(b),
            Err(e) => {
                crate::log!("{} -> {name}: 接続失敗: {}", who.profile.name, plain(&e));
                err = e;
            }
        }
    }
    Err(err)
}

async fn connect(cfg: &Config, who: &PlayerInfo, name: &Arc<str>) -> Result<Backend, Value> {
    let fail = |s: String| text(&s, "red");
    let addr = cfg.servers.get(name).ok_or_else(|| fail(format!("サーバー「{name}」はありません")))?;
    let stream = match timeout(cfg.connect_timeout, TcpStream::connect(addr)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            crate::log!("{name} ({addr}): {e}");
            return Err(fail(format!("サーバー「{name}」に接続できません")));
        }
        Err(_) => return Err(fail(format!("サーバー「{name}」の応答がありません"))),
    };
    let mut c = Conn::new(stream);

    let mut p = vec![0];
    put_varint(&mut p, who.proto.version);
    put_str(&mut p, &handshake_host(&cfg.forwarding, who));
    p.extend_from_slice(&who.port.to_be_bytes());
    p.push(2);
    c.send(&p);
    p.clear();
    p.push(0);
    put_str(&mut p, &who.profile.name);
    p.extend_from_slice(&who.profile.uuid.to_be_bytes());
    c.send(&p);

    let mut late_comp = None;
    let mut forwarded = false;
    let io = |e: String| {
        crate::log!("{name}: ログイン中のエラー: {e}");
        fail(format!("サーバー「{name}」へのログイン中に切断されました"))
    };
    loop {
        c.flush().await.map_err(io)?;
        let pkt = c.recv(MAX_FRAME).await.map_err(io)?;
        let mut r = Reader(&pkt);
        match r.varint().map_err(io)? {
            0 => {
                let s = r.str(262144).map_err(io)?;
                return Err(serde_json::from_str(s).unwrap_or_else(|_| fail(s.into())));
            }
            1 => return Err(fail(format!("サーバー「{name}」の server.properties を online-mode=false にしてください"))),
            2 => {
                if matches!(cfg.forwarding, Forwarding::Modern(_)) && !forwarded {
                    return Err(fail(format!("サーバー「{name}」に転送MOD(FabricProxy-Lite)の設定がありません")));
                }
                if late_comp.is_some() && pkt.last().is_none_or(|options| options & 2 == 0) {
                    late_comp = None;
                }
                return Ok(Backend { name: name.clone(), conn: c, late_comp, hold: true });
            }
            3 => {
                let t = usize::try_from(r.varint().map_err(io)?).ok();
                if who.proto.x25519_login() { late_comp = t } else { c.comp = t }
            }
            4 => {
                let id = r.varint().map_err(io)?;
                let channel = r.str(32767).map_err(io)?;
                let mut p = vec![2];
                put_varint(&mut p, id);
                match &cfg.forwarding {
                    Forwarding::Modern(secret) if channel == "velocity:player_info" => {
                        p.push(1);
                        p.extend(forwarding(secret, who, r.0.first().copied().unwrap_or(1)));
                        forwarded = true;
                    }
                    _ => p.push(0),
                }
                c.send(&p);
            }
            5 => {
                // Cookie request: answer "no such cookie".
                let mut p = vec![4];
                put_str(&mut p, r.str(32767).map_err(io)?);
                p.push(0);
                c.send(&p);
            }
            6 if who.proto.x25519_login() && r.0 == [2] => {
                // Turn compression on early; ViaVersion does this for older
                // servers. The acknowledgement is still sent without it.
                c.send(&[5]);
                c.comp = late_comp.take();
            }
            id => return Err(io(format!("unexpected login packet {id}"))),
        }
    }
}

/// Older forwarding methods add the player's data to the host name.
fn handshake_host(f: &Forwarding, who: &PlayerInfo) -> String {
    let token = match f {
        Forwarding::Legacy => None,
        Forwarding::BungeeGuard(t) => Some(&**t),
        _ => return who.host.clone(),
    };
    let host = who.host.split('\0').next().unwrap_or("");
    let uuid = uuid_str(who.profile.uuid).replace('-', "");
    [host, &who.ip, &uuid, &who.profile.properties_json(token)].join("\0")
}

/// Signed player data in the "modern forwarding" format.
fn forwarding(secret: &[u8], who: &PlayerInfo, requested: u8) -> Vec<u8> {
    // 4 has the same fields as 1; it tells 1.19.3+ servers that chat keys come later.
    let mut d = vec![if requested >= 4 { 4 } else { 1 }];
    put_str(&mut d, &who.ip);
    d.extend_from_slice(&who.profile.uuid.to_be_bytes());
    put_str(&mut d, &who.profile.name);
    who.profile.put_properties(&mut d);
    let mut out = hmac_sha256(secret, &[&d]).to_vec();
    out.append(&mut d);
    out
}

/// Readable form of a chat component for the log.
pub fn plain(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Array(a) => a.iter().map(plain).collect(),
        Value::Object(o) => ["text", "translate", "with", "extra"].iter().filter_map(|k| o.get(*k)).map(plain).collect(),
        _ => String::new(),
    }
}
