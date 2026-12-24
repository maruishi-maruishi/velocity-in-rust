//! Commands shared by the console and by players listed as admins.

use crate::wire::{put_str, put_varint};
use crate::{proto, Cmd, Shared};
use std::sync::Arc;

pub const HELP: &str = "コマンド: list, servers, send <名前|all|+サーバー> <サーバー>, kick <名前> [理由], alert <文>, reload, stop";
/// Admin commands that players can use in the game.
pub const IN_GAME: [&str; 3] = ["send", "alert", "velocity"];

/// `server` is where the sender is, if it is a player. `None`: unknown command.
pub fn run(sh: &Shared, line: &str, server: Option<&str>) -> Option<String> {
    let (cmd, rest) = line.split_once(' ').unwrap_or((line, ""));
    let rest = rest.trim();
    let (first, tail) = rest.split_once(' ').map_or((rest, ""), |(a, b)| (a, b.trim()));
    Some(match cmd {
        "list" | "glist" => sh.summary(),
        "servers" => sh.cfg().servers.iter().map(|(n, a)| format!("{n} = {a}")).collect::<Vec<_>>().join(", "),
        "send" if !tail.is_empty() => send(sh, first, tail, server),
        "kick" if !first.is_empty() => {
            let why = if tail.is_empty() { "キックされました" } else { tail };
            match to_players(sh, |p| p.name.eq_ignore_ascii_case(first), || Cmd::Kick(why.into())) {
                0 => format!("プレイヤー「{first}」はいません"),
                _ => format!("{first} をキックしました"),
            }
        }
        "alert" if !rest.is_empty() => format!("{}人に送りました", to_players(sh, |_| true, || Cmd::Say(rest.into()))),
        "send" => "使い方: send <名前|all|current|+サーバー> <サーバー>".into(),
        "alert" => "使い方: alert <文>".into(),
        "reload" => reload(sh),
        "velocity" => match first {
            "reload" => reload(sh),
            "" | "info" | "version" => {
                let up = sh.started.elapsed().as_secs();
                let time = format!("{}時間{}分", up / 3600, up / 60 % 60);
                format!("velocity-in-rust {} (対応: {}) 稼働時間: {time}", env!("CARGO_PKG_VERSION"), proto::RANGE)
            }
            _ => "使い方: velocity <info|reload>".into(),
        },
        _ => return None,
    })
}

fn to_players(sh: &Shared, which: impl Fn(&crate::Player) -> bool, cmd: impl Fn() -> Cmd) -> usize {
    sh.players().values().filter(|p| which(p)).map(|p| drop(p.tx.send(cmd()))).count()
}

fn send(sh: &Shared, who: &str, to: &str, server: Option<&str>) -> String {
    let Some(to) = sh.cfg().servers.get_key_value(to).map(|x| x.0.clone()) else {
        return format!("サーバー「{to}」はありません");
    };
    let from = if who == "current" { server } else { who.strip_prefix('+') };
    let n = to_players(
        sh,
        |p| {
            let chosen = match from {
                Some(s) => *p.server == *s,
                None => who == "all" || p.name.eq_ignore_ascii_case(who),
            };
            chosen && p.server != to
        },
        || Cmd::Send(to.clone()),
    );
    match n {
        0 => "移動させるプレイヤーがいません".into(),
        _ => format!("{n}人を「{to}」へ移動させます"),
    }
}

fn reload(sh: &Shared) -> String {
    match sh.reload() {
        Ok(None) => "設定を読み込み直しました".into(),
        Ok(Some(keys)) => format!("設定を読み込み直しました。次の項目は再起動すると反映されます: {keys}"),
        Err(e) => format!("設定を読み込めないので、前の設定のまま動かします: {e}"),
    }
}

/// Answer to a tab completion request for one of the `IN_GAME` commands.
pub fn suggest(sh: &Shared, packet_id: i32, transaction: i32, input: &str) -> Vec<u8> {
    let at = input.rfind(' ').map_or(0, |i| i + 1);
    let word = input[at..].to_lowercase();
    let before: Vec<_> = input[..at].trim_start_matches('/').split_whitespace().collect();
    let servers = || sh.cfg().servers.keys().map(|s: &Arc<str>| s.to_string()).collect::<Vec<_>>();
    let mut all = match before[..] {
        ["velocity"] => vec!["info".to_string(), "reload".into()],
        ["send", _] => servers(),
        ["send"] => {
            let mut v: Vec<_> = sh.players().values().map(|p| p.name.to_string()).collect();
            v.extend(["all".into(), "current".into()]);
            v.extend(servers().iter().map(|s| format!("+{s}")));
            v
        }
        _ => vec![],
    };
    all.retain(|s| s.to_lowercase().starts_with(&word));
    all.sort_unstable();
    all.truncate(100);
    let len = |s: &str| s.encode_utf16().count() as i32;
    let mut out = vec![];
    for n in [packet_id, transaction, len(&input[..at]), len(&input[at..]), all.len() as i32] {
        put_varint(&mut out, n);
    }
    for s in &all {
        put_str(&mut out, s);
        out.push(0); // no tooltip
    }
    out
}
