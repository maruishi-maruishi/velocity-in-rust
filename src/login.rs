//! Everything up to the point where the player is authenticated.

use crate::backend::PlayerInfo;
use crate::config::Config;
use crate::conn::{Conn, MAX_FRAME};
use crate::proto::{self, Proto};
use crate::wire::*;
use crate::{crypto, haproxy, session, status, Shared};
use rand::{rngs::OsRng, RngCore};
use serde_json::Value;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::timeout;

pub struct Property {
    name: String,
    value: String,
    signature: Option<String>,
}

pub struct Profile {
    pub uuid: u128,
    pub name: String,
    pub properties: Vec<Property>,
}

impl Profile {
    pub fn put_properties(&self, out: &mut Vec<u8>) {
        put_varint(out, self.properties.len() as i32);
        for p in &self.properties {
            put_str(out, &p.name);
            put_str(out, &p.value);
            out.push(p.signature.is_some() as u8);
            if let Some(s) = &p.signature {
                put_str(out, s);
            }
        }
    }

    /// As sent in the BungeeCord format.
    pub fn properties_json(&self, token: Option<&str>) -> String {
        let own = self.properties.iter().map(|p| (&*p.name, &*p.value, p.signature.as_deref().unwrap_or("")));
        let all = own.chain(token.map(|t| ("bungeeguard-token", t, "")));
        Value::from_iter(all.map(|(n, v, s)| serde_json::json!({ "name": n, "value": v, "signature": s }))).to_string()
    }

    fn offline(name: &str) -> Profile {
        use md5::Digest;
        let d: [u8; 16] = md5::Md5::digest(format!("OfflinePlayer:{name}")).into();
        let uuid = u128::from_be_bytes(d) & !(0xf000 << 64 | 0xc000 << 48) | 0x3000 << 64 | 0x8000 << 48;
        Profile { uuid, name: name.into(), properties: vec![] }
    }
}

/// Packets are tiny before login completes; anything bigger is hostile.
pub const LIMIT: usize = 16 * 1024;

pub async fn handle(sh: Arc<Shared>, stream: tokio::net::TcpStream, addr: SocketAddr) {
    let mut c = Conn::new(stream);
    let cfg = sh.cfg();
    let first = async {
        let mut addr = addr;
        if cfg.haproxy {
            addr = haproxy::read(&mut c).await.map_err(|_| None)?.unwrap_or(addr);
        }
        if c.rbuf.is_empty() {
            c.more().await.map_err(|_| None)?;
        }
        if status::is_legacy(&c.rbuf) {
            let r = status::legacy_response(&sh, &cfg, &c.rbuf);
            c.out().extend_from_slice(&r);
            return Ok(None);
        }
        pre_play(&sh, &cfg, &mut c, SocketAddr::new(addr.ip().to_canonical(), addr.port())).await
    };
    match timeout(Duration::from_secs(30), first).await {
        Err(_) | Ok(Ok(None)) => {}
        Ok(Ok(Some(who))) => return session::run(sh, c, who).await,
        Ok(Err(e)) => {
            if let Some(reason) = e {
                let mut p = vec![0];
                put_str(&mut p, &text(&reason, "red").to_string());
                c.send(&p);
            }
        }
    }
    c.close().await;
}

/// `Ok(None)`: done (status ping). `Err(Some(_))`: tell the client why.
async fn pre_play(sh: &Shared, cfg: &Config, c: &mut Conn, addr: SocketAddr) -> Result<Option<PlayerInfo>, Option<String>> {
    let ip = addr.ip();
    let quiet = |_: String| None;
    let pkt = c.recv(LIMIT).await.map_err(quiet)?;
    let mut r = Reader(&pkt);
    if r.varint().map_err(quiet)? != 0 {
        return Err(None);
    }
    let version = r.varint().map_err(quiet)?;
    let host = r.str(255).map_err(quiet)?.to_string();
    let port = r.u16().map_err(quiet)?;
    match r.varint().map_err(quiet)? {
        1 => {
            let to = status::Target { version, host: &host, port };
            return status::serve(sh, cfg, c, to, &ip.to_string()).await.map(|_| None).map_err(quiet);
        }
        2 => {}
        3 if cfg.accepts_transfers => {}
        3 => return Err(Some("他のサーバーからの転送は受け付けていません".into())),
        _ => return Err(None),
    }

    let proto = proto::find(version).ok_or_else(|| Some(format!("対応バージョン: {}", proto::RANGE)))?;
    if !sh.allow_login(ip) {
        return Err(Some("接続の間隔が短すぎます。少し待ってください".into()));
    }
    let pkt = c.recv(LIMIT).await.map_err(quiet)?;
    let mut r = Reader(&pkt);
    if r.varint().map_err(quiet)? != 0 {
        return Err(None);
    }
    let name = r.str(16).map_err(quiet)?;
    if name.is_empty() || name.len() > 16 || !name.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(Some("プレイヤー名が正しくありません".into()));
    }

    let profile = if cfg.online_mode {
        authenticate(sh, cfg, c, proto, name, ip).await?
    } else {
        Profile::offline(name)
    };
    // Without authentication anyone could kick others by using their name.
    if !(cfg.online_mode && cfg.kick_existing) && sh.players().contains_key(&profile.uuid) {
        return Err(Some("同じ名前のプレイヤーが接続中です".into()));
    }

    if let Some(t) = cfg.compression {
        let mut p = vec![3];
        put_varint(&mut p, t as i32);
        c.send(&p);
        if !proto.x25519_login() {
            c.comp = Some(t);
        }
    }
    let mut p = vec![2];
    p.extend_from_slice(&profile.uuid.to_be_bytes());
    put_str(&mut p, &profile.name);
    profile.put_properties(&mut p);
    if matches!(version, 766 | 767) {
        p.push(1); // strict error handling
    }
    if proto.session_id() {
        p.extend_from_slice(&sh.session_id.to_be_bytes());
    }
    if proto.x25519_login() {
        p.push(if cfg.compression.is_some() { 2 } else { 0 });
    }
    c.send(&p);
    c.flush().await.map_err(quiet)?;
    if c.recv(LIMIT).await.map_err(quiet)? != [3] {
        return Err(None);
    }
    c.comp = cfg.compression;
    Ok(Some(PlayerInfo { proto, profile, host, port, ip: ip.to_string(), client_port: addr.port(), verified: cfg.online_mode }))
}

async fn authenticate(sh: &Shared, cfg: &Config, c: &mut Conn, proto: &Proto, name: &str, ip: IpAddr) -> Result<Profile, Option<String>> {
    let quiet = |_: String| None;
    let bad = || Some("暗号化の手順に失敗しました".to_string());
    let mut p = vec![1];
    let hash;
    let mut late_keys = None;
    if proto.x25519_login() {
        let private = x25519_dalek::StaticSecret::random_from_rng(OsRng);
        let salt = OsRng.next_u64();
        p.extend_from_slice(&salt.to_be_bytes());
        put_str(&mut p, crypto::SERVER_NAME);
        put_bytes(&mut p, &[&crypto::X25519_DER[..], x25519_dalek::PublicKey::from(&private).as_bytes()].concat());
        p.push(1);
        c.send(&p);
        c.flush().await.map_err(quiet)?;

        let pkt = c.recv(LIMIT).await.map_err(quiet)?;
        let mut r = Reader(&pkt);
        if r.varint().map_err(quiet)? != 1 {
            return Err(None);
        }
        let key = r.bytes(128).map_err(quiet)?.strip_prefix(&crypto::X25519_DER[..]);
        let key: [u8; 32] = key.and_then(|k| k.try_into().ok()).ok_or_else(bad)?;
        let k = crypto::session_keys(&private, key, name, proto.version, salt).ok_or_else(bad)?;
        // Both sides are unauthenticated here; this only detects tampering.
        if r.0 != k.integrity {
            return Err(bad());
        }
        hash = k.auth_id.clone();
        late_keys = Some(k);
    } else {
        let token = OsRng.next_u32().to_be_bytes();
        put_str(&mut p, "");
        put_bytes(&mut p, &sh.rsa_public);
        put_bytes(&mut p, &token);
        if proto.version >= 766 {
            p.push(1);
        }
        c.send(&p);
        c.flush().await.map_err(quiet)?;

        let pkt = c.recv(LIMIT).await.map_err(quiet)?;
        let mut r = Reader(&pkt);
        if r.varint().map_err(quiet)? != 1 {
            return Err(None);
        }
        let secret = r.bytes(256).map_err(quiet)?.to_vec();
        let echoed = r.bytes(256).map_err(quiet)?.to_vec();
        let rsa = sh.rsa.clone();
        let (secret, echoed) = tokio::task::spawn_blocking(move || {
            let d = |b: &[u8]| rsa.decrypt_blinded(&mut OsRng, rsa::Pkcs1v15Encrypt, b).ok();
            (d(&secret), d(&echoed))
        })
        .await
        .map_err(|_| bad())?;
        let secret: [u8; 16] = secret.and_then(|s| s.try_into().ok()).ok_or_else(bad)?;
        if echoed.as_deref() != Some(&token) || !c.rbuf.is_empty() {
            return Err(bad());
        }
        hash = crypto::session_hash(&secret, &sh.rsa_public);
        // From here on the client expects encryption, also for error messages.
        c.dec = Some(crypto::Cfb8::new(&secret, &secret));
        c.set_enc(crypto::Cfb8::new(&secret, &secret));
    }

    let mut url = format!("{}?username={}&serverId={hash}", cfg.session_server, percent(name));
    if cfg.block_proxies {
        url += &format!("&ip={}", percent(&ip.to_string()));
    }
    let agent = sh.http.clone();
    let body = tokio::task::spawn_blocking(move || agent.get(&url).call()?.body_mut().read_to_string())
        .await
        .map_err(|_| None)?
        .map_err(|e| {
            crate::log!("認証サーバーのエラー: {e}");
            Some("Mojang の認証サーバーに接続できません。後でもう一度試してください".to_string())
        })?;
    let profile = parse_profile(&body)
        .ok_or_else(|| Some("ログイン情報を確認できませんでした。ゲームを再起動してください".to_string()))?;

    if let Some(k) = late_keys {
        c.send(&[6, 1]); // apply options: encryption
        c.flush().await.map_err(quiet)?;
        if c.recv(LIMIT).await.map_err(quiet)? != [5] || !c.rbuf.is_empty() {
            return Err(None);
        }
        c.dec = Some(k.c2s);
        c.set_enc(k.s2c);
    }
    Ok(profile)
}

fn parse_profile(body: &str) -> Option<Profile> {
    let v: Value = serde_json::from_str(body).ok()?;
    let s = |v: &Value, k: &str| v.get(k)?.as_str().map(String::from);
    let properties = v.get("properties").and_then(Value::as_array).map_or(vec![], |a| {
        a.iter()
            .filter_map(|p| Some(Property { name: s(p, "name")?, value: s(p, "value")?, signature: s(p, "signature") }))
            .collect()
    });
    Some(Profile { uuid: u128::from_str_radix(&s(&v, "id")?, 16).ok()?, name: s(&v, "name")?, properties })
}

fn percent(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'-' | b'.' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

pub fn uuid_str(u: u128) -> String {
    let h = format!("{u:032x}");
    [&h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..]].join("-")
}

const _: () = assert!(LIMIT <= MAX_FRAME);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_uuid() {
        assert_eq!(uuid_str(Profile::offline("Notch").uuid), "b50ad385-829d-3141-a216-7e7d7539ba7f");
    }

    #[test]
    fn profile_json() {
        let p = parse_profile(r#"{"id":"069a79f444e94726a5befca90e38aaf5","name":"Notch","properties":[{"name":"textures","value":"x"}]}"#).unwrap();
        assert_eq!(uuid_str(p.uuid), "069a79f4-44e9-4726-a5be-fca90e38aaf5");
        assert_eq!(p.properties.len(), 1);
        assert!(parse_profile("").is_none());
    }
}
