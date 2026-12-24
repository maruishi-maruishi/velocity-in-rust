//! GameSpy 4 "query" protocol over UDP, used by server list sites and monitors.

use crate::backend::plain;
use crate::{log, proto, Shared};
use std::hash::{BuildHasher, RandomState};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;
use tokio::net::UdpSocket;

pub async fn serve(sh: Arc<Shared>, socket: UdpSocket, map: String) {
    let (keys, start) = (RandomState::new(), Instant::now());
    let mut buf = [0; 64];
    loop {
        let Ok((n, from)) = socket.recv_from(&mut buf).await else {
            // Windows reports earlier unreachable receivers here.
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            continue;
        };
        // The token proves that the sender's address is real. It is derived
        // from the address, so nothing has to be remembered.
        let slot = start.elapsed().as_secs() / 30;
        let token = |slot: u64| (keys.hash_one((from, slot)) as i32 & i32::MAX).to_string();
        if let Some(r) = answer(&buf[..n], &[token(slot), token(slot.wrapping_sub(1))], || info(&sh, &map, socket.local_addr().ok())) {
            let _ = socket.send_to(&r, from).await;
        }
    }
}

struct Info {
    fields: Vec<(&'static str, String)>,
    players: Vec<String>,
}

fn info(sh: &Shared, map: &str, addr: Option<SocketAddr>) -> Info {
    let cfg = sh.cfg();
    let players: Vec<_> = sh.players().values().map(|p| p.name.to_string()).collect();
    let port = cfg.bind.rsplit(':').next().unwrap_or("25565").to_string();
    Info {
        fields: vec![
            ("hostname", plain(&cfg.motd).replace('\n', " ")),
            ("gametype", "SMP".into()),
            ("game_id", "MINECRAFT".into()),
            ("version", proto::RANGE.into()),
            ("plugins", "".into()),
            ("map", map.into()),
            ("numplayers", players.len().to_string()),
            ("maxplayers", cfg.show_max_players.to_string()),
            ("hostport", port),
            ("hostip", addr.map_or("".into(), |a| a.ip().to_string())),
        ],
        players,
    }
}

fn answer(req: &[u8], tokens: &[String; 2], info: impl FnOnce() -> Info) -> Option<Vec<u8>> {
    let (head, rest) = req.split_at_checked(7)?;
    if head[..2] != [0xfe, 0xfd] {
        return None;
    }
    let mut out = vec![head[2]];
    out.extend_from_slice(&head[3..7]);
    let put = |out: &mut Vec<u8>, s: &str| {
        out.extend(s.bytes().filter(|b| *b != 0));
        out.push(0);
    };
    match head[2] {
        9 => put(&mut out, &tokens[0]),
        0 => {
            let token = i32::from_be_bytes(rest.get(..4)?.try_into().ok()?).to_string();
            if !tokens.contains(&token) {
                return None;
            }
            let i = info();
            if rest.len() < 8 {
                for (k, v) in &i.fields {
                    match *k {
                        "hostport" => out.extend_from_slice(&v.parse::<u16>().unwrap_or(0).to_le_bytes()),
                        "game_id" | "version" | "plugins" => {}
                        _ => put(&mut out, v),
                    }
                }
            } else {
                out.extend_from_slice(b"splitnum\0\x80\0");
                for (k, v) in &i.fields {
                    put(&mut out, k);
                    put(&mut out, v);
                }
                out.extend_from_slice(b"\0\x01player_\0\0");
                for p in &i.players {
                    if out.len() < 60_000 {
                        put(&mut out, p);
                    }
                }
                out.push(0);
            }
        }
        _ => return None,
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn needs_a_valid_token() {
        let t = ["123".to_string(), "7".to_string()];
        let info = || Info { fields: vec![("hostname", "h".into()), ("hostport", "258".into())], players: vec!["A".into()] };
        let ask = |ty: u8, rest: &[u8]| answer(&[&[0xfe, 0xfd, ty, 0, 0, 0, 1], rest].concat(), &t, info);
        assert_eq!(ask(9, &[]).unwrap(), b"\x09\0\0\0\x01123\0");
        assert_eq!(ask(0, &[0, 0, 0, 123]).unwrap(), b"\0\0\0\0\x01h\0\x02\x01");
        assert!(ask(0, &[0, 0, 0, 7, 0, 0, 0, 0]).unwrap().ends_with(b"player_\0\0A\0\0"));
        assert!(ask(0, &[0, 0, 0, 1]).is_none() && ask(0, &[]).is_none() && ask(5, &[]).is_none());
    }
}

pub async fn bind(bind: &str, port: u16) -> Result<UdpSocket, String> {
    let host = bind.rsplit_once(':').map_or("0.0.0.0", |x| x.0);
    let s = UdpSocket::bind(format!("{host}:{port}")).await.map_err(|e| format!("query {host}:{port}: {e}"))?;
    log!("Query を UDP {port} で待ち受け中");
    Ok(s)
}
