//! The BungeeCord plugin message channel: backend servers use it to ask the
//! proxy about players or to move them. Written from the public channel
//! documentation (spigotmc.org, "Bukkit & BungeeCord plugin messaging").

use crate::backend::PlayerInfo;
use crate::wire::{nbt_str, put_str, put_varint, text};
use crate::{Cmd, Player, Shared};
use std::collections::HashSet;
use std::sync::Arc;

pub const CHANNEL: &str = "bungeecord:main";
/// Packet id, channel length, channel name.
pub const PREFIX: usize = 2 + CHANNEL.len();
/// Largest packet that is searched for messages.
pub const MAX: usize = 33 * 1024;

#[inline]
pub fn is_message(packet: &[u8], id: i32) -> bool {
    packet.len() >= PREFIX
        && packet[0] as i32 == id
        && packet[1] as usize == CHANNEL.len()
        && packet[2..PREFIX] == *CHANNEL.as_bytes()
}

pub fn packet(id: i32, channel: &str, body: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(channel.len() + body.len() + 4);
    put_varint(&mut p, id);
    put_str(&mut p, channel);
    p.extend_from_slice(body);
    p
}

pub enum Action {
    Reply(Vec<u8>),
    Connect(Arc<str>),
}

/// Fields as written by Java's `DataOutputStream`.
struct Input<'a>(&'a [u8]);

impl<'a> Input<'a> {
    fn take(&mut self) -> Option<&'a [u8]> {
        let n = u16::from_be_bytes(self.0.get(..2)?.try_into().ok()?) as usize;
        let s = self.0.get(2..2 + n)?;
        self.0 = &self.0[2 + n..];
        Some(s)
    }
    fn utf(&mut self) -> Option<String> {
        Some(String::from_utf8_lossy(self.take()?).into_owned())
    }
}

fn reply(fields: &[&str]) -> Vec<u8> {
    let mut out = vec![];
    fields.iter().for_each(|f| nbt_str(&mut out, f));
    out
}

/// `id` and `who` belong to the player whose connection carried the request.
/// Malformed or unknown requests are ignored, like other proxies do.
pub fn handle(sh: &Shared, id: u64, who: &PlayerInfo, server: &Arc<str>, request: &[u8]) -> Option<Action> {
    let mut r = Input(request);
    let sub = r.utf()?;
    let players = sh.players();
    let by_name = |name: &str| players.values().find(|p| p.name.eq_ignore_ascii_case(name));
    let on = |server: &str| players.values().filter(|p| server == "ALL" || *p.server == *server).collect::<Vec<_>>();
    let cfg = sh.cfg();
    let known = |name: &str| cfg.servers.get_key_value(name).map(|(k, _)| k.clone());
    let own = players.get(&who.profile.uuid).filter(|p| p.id == id)?;
    let send = |p: &Player, c: Cmd| drop(p.tx.send(c));

    let out = match sub.as_str() {
        "Connect" => return Some(Action::Connect(known(&r.utf()?)?)),
        "ConnectOther" => {
            let (player, to) = (r.utf()?, r.utf()?);
            send(by_name(&player)?, Cmd::Send(known(&to)?));
            return None;
        }
        "IP" => with_int(reply(&["IP", &own.addr.0]), own.addr.1 as i32),
        "IPOther" => {
            let p = by_name(&r.utf()?)?;
            with_int(reply(&["IPOther", &p.name, &p.addr.0]), p.addr.1 as i32)
        }
        "PlayerCount" => {
            let s = r.utf()?;
            with_int(reply(&["PlayerCount", &s]), on(&s).len() as i32)
        }
        "PlayerList" => {
            let s = r.utf()?;
            let names: Vec<_> = on(&s).iter().map(|p| &*p.name).collect();
            reply(&["PlayerList", &s, &names.join(", ")])
        }
        "GetServers" => {
            let names: Vec<_> = cfg.servers.keys().map(|s| &**s).collect();
            reply(&["GetServers", &names.join(", ")])
        }
        "GetServer" => reply(&["GetServer", server]),
        "GetPlayerServer" => {
            let p = by_name(&r.utf()?)?;
            reply(&["GetPlayerServer", &p.name, &p.server])
        }
        "UUID" => reply(&["UUID", &format!("{:032x}", own.uuid)]),
        "UUIDOther" => {
            let p = by_name(&r.utf()?)?;
            reply(&["UUIDOther", &p.name, &format!("{:032x}", p.uuid)])
        }
        "ServerIP" => {
            let s = known(&r.utf()?)?;
            let (host, port) = cfg.servers[&s].rsplit_once(':')?;
            let mut out = reply(&["ServerIP", &s, host]);
            out.extend_from_slice(&port.parse::<u16>().ok()?.to_be_bytes());
            out
        }
        "Message" | "MessageRaw" => {
            let (to, msg) = (r.utf()?, r.utf()?);
            let msg = if sub == "Message" { serde_json::json!({ "text": msg }) } else { serde_json::from_str(&msg).ok()? };
            if to == "ALL" {
                players.values().for_each(|p| send(p, Cmd::SayJson(msg.clone())));
            } else {
                send(by_name(&to)?, Cmd::SayJson(msg));
            }
            return None;
        }
        "KickPlayer" | "KickPlayerRaw" => {
            let (player, why) = (r.utf()?, r.utf()?);
            let why = if sub == "KickPlayer" { text(&why, "white") } else { serde_json::from_str(&why).ok()? };
            send(by_name(&player)?, Cmd::KickJson(why));
            return None;
        }
        "Forward" | "ForwardToPlayer" => {
            let to = r.utf()?;
            // Channel, length and data are passed on exactly as received.
            let body: Arc<[u8]> = r.0.into();
            r.take()?;
            r.take()?;
            if sub == "ForwardToPlayer" {
                send(by_name(&to)?, Cmd::Bungee(body));
                return None;
            }
            // Each server gets it once, through any of its players.
            let mut done = HashSet::from([server.clone()]);
            for p in players.values().filter(|p| !p.server.is_empty()) {
                let wanted = matches!(to.as_str(), "ALL" | "ONLINE") || *p.server == *to;
                if wanted && done.insert(p.server.clone()) {
                    send(p, Cmd::Bungee(body.clone()));
                }
            }
            return None;
        }
        _ => return None,
    };
    Some(Action::Reply(out))
}

fn with_int(mut out: Vec<u8>, n: i32) -> Vec<u8> {
    out.extend_from_slice(&n.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognises_only_its_channel() {
        let p = packet(0x18, CHANNEL, b"x");
        assert!(is_message(&p, 0x18) && !is_message(&p, 0x19));
        assert!(!is_message(&packet(0x18, "minecraft:brandx", b"x"), 0x18));
        assert!(!is_message(&p[..PREFIX - 1], 0x18));
    }

    #[test]
    fn input_is_bounds_checked() {
        assert!(Input(&[0, 5, b'a']).utf().is_none());
        assert_eq!(Input(&reply(&["Connect"])).utf().unwrap(), "Connect");
    }
}
