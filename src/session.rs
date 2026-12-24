//! The relay. One task per player drives both sockets without locks.
//!
//! Frames are forwarded byte for byte whenever possible. Only packets that can
//! change the connection state, plus chat commands, are looked at.

use crate::backend::{connect_any, plain, Backend, PlayerInfo};
use crate::config::{Config, Rate};
use crate::{admin, bungee};
use crate::conn::{inflate, inflate_prefix, parse_frame, put_frame, Conn, MAX_FRAME};
use crate::proto::{self, Proto};
use crate::login::uuid_str;
use crate::wire::*;
use crate::{Cmd, Player, Shared};
use serde_json::Value;
use std::future::{pending, Future};
use std::io::ErrorKind::WouldBlock;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Phase {
    Config,
    Play,
    /// Told the client to reconfigure; its packets are for the old server.
    WaitAck,
}

/// A chat component, either ours or already encoded by a backend.
enum Msg {
    Json(Value),
    Raw(Vec<u8>),
}

struct Connecting {
    fut: Pin<Box<dyn Future<Output = Result<Backend, Value>> + Send>>,
    fallback: bool,
}

/// Connection state shared by both relay directions.
struct State {
    sh: Arc<Shared>,
    /// Refreshed from `sh` every few seconds and before commands.
    cfg: Arc<Config>,
    who: Arc<PlayerInfo>,
    proto: &'static Proto,
    c2s: Phase,
    s2c: Phase,
    in_bundle: bool,
    /// Server packets left to search for the command list after joining.
    scan: u32,
    client_info: Option<Vec<u8>>,
    brand: Option<Vec<u8>>,
    /// Shown once the client is in the world.
    notice: Option<Msg>,
    /// Commands typed by the player, handled after the relay step.
    commands: Vec<String>,
    /// Packets for the client that answer its own.
    replies: Vec<Vec<u8>>,
    /// The client broke a limit and must go.
    abuse: Option<&'static str>,
    budget: Budget,
    command_gap: Gap,
    tab_gap: Gap,
    kicked: Option<Vec<u8>>,
    /// BungeeCord requests from the server, handled after the relay step.
    requests: Vec<Vec<u8>>,
    /// The server disconnected the client itself during configuration.
    closing: bool,
}

/// Allowance for packets, bytes and decompressed bytes from the client.
struct Budget {
    left: [f64; 3],
    at: Instant,
}

impl Budget {
    fn refill(&mut self, cfg: &Config) {
        let passed = self.at.elapsed().as_secs_f64();
        self.at = Instant::now();
        for (left, rate) in self.left.iter_mut().zip(cfg.limits.rates) {
            let full = if rate > 0 { rate as f64 * cfg.limits.seconds } else { f64::INFINITY };
            *left = (*left + passed * rate as f64).min(full);
            if rate <= 0 {
                *left = full;
            }
        }
    }

    fn spend(&mut self, amounts: [usize; 3]) -> bool {
        self.left.iter_mut().zip(amounts).for_each(|(left, n)| *left -= n as f64);
        self.left.iter().all(|left| *left >= 0.0)
    }
}

#[derive(PartialEq, Debug)]
enum Pace {
    Fine,
    TooFast,
    Kick,
}

/// Time since the last allowed event of one kind.
#[derive(Default)]
struct Gap {
    last: Option<Instant>,
    early: i64,
}

impl Gap {
    fn check(&mut self, rate: &Rate) -> Pace {
        if self.last.is_some_and(|t| t.elapsed() < rate.gap) {
            self.early += 1;
            return if rate.kick_after > 0 && self.early > rate.kick_after { Pace::Kick } else { Pace::TooFast };
        }
        (self.last, self.early) = (Some(Instant::now()), 0);
        Pace::Fine
    }
}

struct Session {
    who: Arc<PlayerInfo>,
    client: Conn,
    backend: Option<Backend>,
    connecting: Option<Connecting>,
    ready: Option<Backend>,
    st: State,
    /// Why the last server was lost.
    lost: Option<Msg>,
}

enum Event {
    ClientRead,
    ServerRead,
    Writable,
    Connected(Result<Backend, Value>),
    Cmd(Option<Cmd>),
    Tick,
}

pub async fn run(sh: Arc<Shared>, client: Conn, who: PlayerInfo) {
    let (tx, rx) = mpsc::unbounded_channel();
    let (uuid, name) = (who.profile.uuid, who.profile.name.clone());
    let id = sh.next_id();
    let player = Player { id, uuid, name: name.as_str().into(), server: "".into(), addr: (who.ip.clone(), who.client_port), tx };
    if let Some(old) = sh.players().insert(uuid, player) {
        let _ = old.tx.send(Cmd::Kick("別の場所からログインしました".into()));
    }
    let cfg = sh.cfg();
    if cfg.log_connections {
        crate::log!("{name} ({}) が接続 [{}]", cfg.shown_ip(&who.ip), who.proto.name);
    }
    let first = cfg.first_servers(&who.host).to_vec();
    let who = Arc::new(who);
    let mut s = Session {
        st: State {
            sh: sh.clone(),
            cfg,
            who: who.clone(),
            proto: who.proto,
            c2s: Phase::Config,
            s2c: Phase::Config,
            in_bundle: false,
            scan: 0,
            client_info: None,
            brand: None,
            notice: None,
            commands: vec![],
            replies: vec![],
            abuse: None,
            budget: Budget { left: [f64::INFINITY; 3], at: Instant::now() },
            command_gap: Gap::default(),
            tab_gap: Gap::default(),
            kicked: None,
            requests: vec![],
            closing: false,
        },
        who,
        client,
        backend: None,
        connecting: None,
        ready: None,
        lost: None,
    };
    s.connect(first, true);
    let end = s.drive(rx, id).await;

    {
        let mut players = sh.players();
        if players.get(&uuid).is_some_and(|p| p.id == id) {
            players.remove(&uuid);
        }
    }
    match end {
        Ok(reason) => {
            let why = match &reason {
                Msg::Json(v) => plain(v),
                Msg::Raw(_) => "サーバーからキック".into(),
            };
            if s.st.cfg.log_connections {
                crate::log!("{name} を切断: {why}");
            }
            let id = if s.st.s2c == Phase::Play { s.st.proto.disconnect } else { s.st.proto.cfg_disconnect() };
            s.close_bundle();
            let mut p = vec![];
            put_varint(&mut p, id);
            s.st.put_msg(&mut p, &reason);
            s.client.send(&p);
        }
        Err(e) if s.st.cfg.log_connections => crate::log!("{name} が切断 ({e})"),
        Err(_) => {}
    }
    drop(s.backend);
    s.client.close().await;
}

impl Session {
    fn connect(&mut self, names: Vec<Arc<str>>, fallback: bool) {
        let fut = Box::pin(connect_any(self.st.sh.clone(), self.who.clone(), names));
        self.connecting = Some(Connecting { fut, fallback });
    }

    /// `Ok`: disconnect the client with this reason. `Err`: the client is gone.
    async fn drive(&mut self, mut rx: mpsc::UnboundedReceiver<Cmd>, id: u64) -> Result<Msg, String> {
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            self.switch(id);
            self.client.try_flush().map_err(|e| e.to_string())?;
            if let Some(b) = &mut self.backend {
                if b.conn.try_flush().is_err() {
                    b.conn.discard_out(); // reading reports the reason
                }
            }
            if self.st.closing && !self.client.has_out() {
                return Err("サーバーが切断".into());
            }

            // A side is only read while the other side accepts data, which
            // gives natural backpressure in each direction independently.
            let ev = {
                let c = &self.client;
                let b = self.backend.as_ref();
                let (c_out, b_out) = (c.has_out(), b.is_some_and(|b| b.conn.has_out()));
                let bs = async {
                    match b {
                        Some(b) => b.conn.stream.readable().await,
                        None => pending().await,
                    }
                };
                let bw = async {
                    match b {
                        Some(b) => b.conn.stream.writable().await,
                        None => pending().await,
                    }
                };
                let connecting = &mut self.connecting;
                tokio::select! {
                    _ = bs, if !c_out && b.is_some_and(|b| !b.hold) => Event::ServerRead,
                    _ = c.stream.readable(), if !b_out => Event::ClientRead,
                    _ = c.stream.writable(), if c_out => Event::Writable,
                    _ = bw, if b_out => Event::Writable,
                    r = async { connecting.as_mut().unwrap().fut.as_mut().await }, if connecting.is_some() => Event::Connected(r),
                    m = rx.recv() => Event::Cmd(m),
                    _ = tick.tick() => Event::Tick,
                }
            };

            match ev {
                Event::Writable => {}
                Event::ClientRead => {
                    match self.client.try_fill() {
                        Ok(0) => return Err("正常終了".into()),
                        Err(e) if e.kind() != WouldBlock => return Err(e.to_string()),
                        _ => {}
                    }
                    self.st.client_to_server(&mut self.client, &mut self.backend)?;
                    if let Some(why) = self.st.abuse {
                        return Ok(Msg::Json(text(why, "red")));
                    }
                    for p in std::mem::take(&mut self.st.replies) {
                        if self.st.s2c == Phase::Play {
                            self.client.send(&p);
                        }
                    }
                    for c in std::mem::take(&mut self.st.commands) {
                        self.command(&c);
                    }
                }
                Event::ServerRead => {
                    let b = self.backend.as_mut().unwrap();
                    let r = b.conn.try_fill();
                    let eof = matches!(&r, Ok(0)) || matches!(&r, Err(e) if e.kind() != WouldBlock);
                    let parsed = self.st.server_to_client(b, &mut self.client);
                    if let Err(e) = &parsed {
                        crate::log!("{}: 不正なデータ: {e}", b.name);
                    }
                    for m in std::mem::take(&mut self.st.requests) {
                        self.bungee(&m, id);
                    }
                    if self.st.closing {
                        self.backend = None;
                    } else if let Some(raw) = self.st.kicked.take() {
                        if let Some(end) = self.server_lost(Msg::Raw(raw)) {
                            return Ok(end);
                        }
                    } else if eof || parsed.is_err() {
                        let m = Msg::Json(text("サーバーとの接続が切れました", "red"));
                        if !self.st.cfg.failover {
                            return Ok(m);
                        }
                        if let Some(end) = self.server_lost(m) {
                            return Ok(end);
                        }
                    }
                }
                Event::Connected(r) => {
                    let fallback = self.connecting.take().unwrap().fallback;
                    match r {
                        Ok(b) => self.ready = Some(b),
                        Err(e) if self.backend.is_some() => self.tell(Msg::Json(e)),
                        Err(e) if fallback => return Ok(self.lost.take().unwrap_or(Msg::Json(e))),
                        Err(e) => {
                            let lost = self.lost.take().unwrap_or(Msg::Json(e));
                            if let Some(end) = self.fall_back(lost, None) {
                                return Ok(end);
                            }
                        }
                    }
                }
                Event::Cmd(None) => return Err("終了".into()),
                Event::Cmd(Some(Cmd::Kick(m))) => return Ok(Msg::Json(text(&m, "red"))),
                Event::Cmd(Some(Cmd::Say(m))) => self.tell(Msg::Json(text(&m, "gold"))),
                Event::Cmd(Some(Cmd::Send(s))) => self.go(s),
                Event::Cmd(Some(Cmd::SayJson(m))) => self.tell(Msg::Json(m)),
                Event::Cmd(Some(Cmd::KickJson(m))) => return Ok(Msg::Json(m)),
                Event::Cmd(Some(Cmd::Bungee(m))) => self.send_bungee(&m),
                Event::Tick => {
                    self.st.cfg = self.st.sh.cfg();
                    let limit = self.st.cfg.read_timeout;
                    let idle = self.connecting.is_none() && self.ready.is_none();
                    let b_out = self.backend.as_ref().is_some_and(|b| b.conn.has_out());
                    if idle && !b_out && self.client.last_read.elapsed() > limit {
                        return Err("タイムアウト".into());
                    }
                    let dead = |b: &Backend| !b.hold && b.conn.last_read.elapsed() > limit;
                    if !self.client.has_out() && self.backend.as_ref().is_some_and(dead) {
                        let m = Msg::Json(text("サーバーの応答がなくなりました", "red"));
                        if let Some(end) = self.server_lost(m) {
                            return Ok(end);
                        }
                    }
                }
            }
        }
    }

    /// Moves the player to a freshly connected server once the client can.
    fn switch(&mut self, id: u64) {
        if self.ready.is_none() {
            return;
        }
        match (self.st.s2c, self.st.c2s) {
            (Phase::Config, Phase::Config) if self.backend.is_none() => {
                let mut b = self.ready.take().unwrap();
                b.begin(self.st.proto, self.st.client_info.as_deref(), self.st.brand.as_deref());
                self.backend = Some(b);
            }
            (Phase::Play, Phase::Play) if self.backend.is_none() || !self.st.in_bundle => {
                self.close_bundle();
                let mut p = vec![];
                put_varint(&mut p, self.st.proto.start_config);
                self.client.send(&p);
                self.backend = self.ready.take();
                (self.st.s2c, self.st.c2s) = (Phase::Config, Phase::WaitAck);
                if let Some(m) = self.lost.take() {
                    self.st.notice = Some(m);
                }
            }
            _ => return,
        }
        let server = self.backend.as_ref().unwrap().name.clone();
        if self.st.cfg.log_connections {
            crate::log!("{} -> {server}", self.who.profile.name);
        }
        if let Some(p) = self.st.sh.players().get_mut(&self.who.profile.uuid).filter(|p| p.id == id) {
            p.server = server;
        }
    }

    /// The client rejects connection changes inside a packet bundle.
    fn close_bundle(&mut self) {
        if std::mem::take(&mut self.st.in_bundle) && self.st.s2c == Phase::Play {
            self.client.send(&[proto::BUNDLE_DELIMITER as u8]);
        }
    }

    /// Returns the disconnect reason if there is nowhere left to go.
    fn server_lost(&mut self, why: Msg) -> Option<Msg> {
        let b = self.backend.take()?;
        if self.st.s2c != Phase::Play {
            return Some(why);
        }
        if self.connecting.is_some() || self.ready.is_some() {
            self.lost = Some(why);
            return None;
        }
        self.fall_back(why, Some(&b.name))
    }

    fn fall_back(&mut self, why: Msg, except: Option<&Arc<str>>) -> Option<Msg> {
        let names: Vec<_> = self.st.cfg.try_order.iter().filter(|n| Some(*n) != except).cloned().collect();
        if names.is_empty() {
            return Some(why);
        }
        self.lost = Some(why);
        self.connect(names, true);
        None
    }

    fn tell(&mut self, m: Msg) {
        if self.st.s2c == Phase::Play {
            self.st.put_chat(self.client.comp, self.client.out(), &m);
        }
    }

    fn go(&mut self, name: Arc<str>) {
        self.st.cfg = self.st.sh.cfg();
        let msg = if !self.st.cfg.servers.contains_key(&name) {
            text(&format!("サーバー「{name}」はありません"), "red")
        } else if self.backend.as_ref().is_some_and(|b| b.name == name) {
            text("すでにそのサーバーにいます", "red")
        } else if self.connecting.is_some() || self.ready.is_some() || self.st.s2c != Phase::Play {
            text("移動中です。少し待ってください", "red")
        } else {
            self.connect(vec![name.clone()], false);
            text(&format!("「{name}」に接続中..."), "gray")
        };
        self.tell(Msg::Json(msg));
    }

    /// Runs a request that the player's server sent on the BungeeCord channel.
    fn bungee(&mut self, request: &[u8], id: u64) {
        let Some(server) = self.backend.as_ref().map(|b| b.name.clone()) else { return };
        match bungee::handle(&self.st.sh, id, &self.who, &server, request) {
            Some(bungee::Action::Reply(m)) => self.send_bungee(&m),
            Some(bungee::Action::Connect(to)) if to != server => self.go(to),
            _ => {}
        }
    }

    fn send_bungee(&mut self, body: &[u8]) {
        if let Some(b) = self.backend.as_mut().filter(|b| !b.hold && self.st.c2s == Phase::Play) {
            b.conn.send(&bungee::packet(self.st.proto.payload_s, bungee::CHANNEL, body));
        }
    }

    fn command(&mut self, line: &str) {
        let mut words = line.split_whitespace();
        let msg = match (words.next(), words.next()) {
            (Some("server"), Some(name)) => return self.go(name.into()),
            (Some("server"), None) => {
                let here = self.backend.as_ref().map_or("", |b| &*b.name);
                let all: Vec<_> = self.st.cfg.servers.keys().map(|s| &**s).collect();
                format!("現在: {here} / サーバー: {} (/server 名前 で移動)", all.join(", "))
            }
            _ => {
                let here = self.backend.as_ref().map(|b| b.name.clone());
                admin::run(&self.st.sh, line, here.as_deref()).unwrap_or_default()
            }
        };
        self.tell(Msg::Json(text(&msg, "yellow")));
    }
}

fn packet_id(p: &[u8]) -> Res<(i32, &[u8])> {
    let (id, n) = peek_varint(p, 5)?.ok_or("empty packet")?;
    Ok((id, &p[n..]))
}

/// What to do with an inspected server packet.
enum Act {
    Keep,
    Drop,
    Replace(Vec<u8>),
}

impl State {
    fn is_admin(&self) -> bool {
        self.who.verified && self.cfg.is_admin(&self.who.profile.name, &uuid_str(self.who.profile.uuid))
    }

    fn is_ours(&self, line: &str) -> bool {
        match line.split(' ').next().unwrap_or("") {
            "server" => self.cfg.server_command_for_all || self.is_admin(),
            "glist" => true,
            c => admin::IN_GAME.contains(&c) && self.is_admin(),
        }
    }

    fn put_msg(&self, out: &mut Vec<u8>, m: &Msg) {
        match m {
            Msg::Json(v) => put_component(out, self.proto.version, v),
            Msg::Raw(r) => out.extend_from_slice(r),
        }
    }

    fn put_chat(&self, comp: Option<usize>, out: &mut Vec<u8>, m: &Msg) {
        let mut p = vec![];
        put_varint(&mut p, self.proto.system_chat);
        self.put_msg(&mut p, m);
        p.push(0); // chat, not action bar
        put_frame(out, comp, &p);
    }

    fn server_to_client(&mut self, b: &mut Backend, client: &mut Conn) -> Res<()> {
        let src = &mut b.conn;
        let comp = client.comp;
        let zipped = src.comp.is_some();
        // The client accepts any mix of compressed and plain packets, so
        // frames can be copied whatever the two thresholds are.
        let copy = zipped == comp.is_some();
        let out = client.out();
        let (mut pos, mut tmp) = (src.rpos, vec![]);
        let mut run = pos; // start of frames that are not copied yet
        let r = loop {
            let f = match parse_frame(&src.rbuf, pos, zipped, MAX_FRAME) {
                Ok(Some(f)) => f,
                Ok(None) => break Ok(()),
                Err(e) => break Err(e),
            };
            pos = f.raw.end;
            let mut data = &src.rbuf[f.data.clone()];
            // State-changing packets are tiny. Large ones only matter until
            // the command list has been seen.
            let look = f.zlen <= 16
                || self.s2c == Phase::Play
                    && (self.scan > 0
                        || self.cfg.bungee_channel
                            && f.zlen <= bungee::MAX
                            && bungee::is_message(inflate_prefix(&mut [0; bungee::PREFIX], data), self.proto.payload_c));
            if f.zlen > 0 && (look || !copy) {
                tmp.clear();
                if let Err(e) = inflate(&mut tmp, data, f.zlen) {
                    pos = f.raw.start;
                    break Err(e);
                }
                data = &tmp;
            }
            let mut replaced = None;
            if look {
                match self.inspect_s2c(data) {
                    Ok(Act::Keep) => {}
                    Ok(Act::Replace(x)) => replaced = Some(x),
                    Ok(Act::Drop) => {
                        if copy {
                            out.extend_from_slice(&src.rbuf[run..f.raw.start]);
                            run = pos;
                        }
                        continue;
                    }
                    Err(e) => {
                        pos = f.raw.start;
                        break Err(e);
                    }
                }
                if self.kicked.is_some() {
                    out.extend_from_slice(if copy { &src.rbuf[run..f.raw.start] } else { &[] });
                    run = pos;
                    break Ok(());
                }
            }
            if copy && replaced.is_none() {
                continue;
            }
            if copy {
                out.extend_from_slice(&src.rbuf[run..f.raw.start]);
                run = pos;
            }
            put_frame(out, comp, replaced.as_deref().unwrap_or(data));
            if replaced.is_some() {
                if let Some(m) = self.notice.take() {
                    self.put_chat(comp, out, &m);
                }
            }
        };
        if copy {
            // On error `pos` is still at the bad frame, so only good ones are copied.
            out.extend_from_slice(&src.rbuf[run..pos.max(run)]);
        }
        src.rpos = pos;
        src.compact();
        if !client.has_out() {
            client.discard_out();
        }
        r
    }

    fn inspect_s2c(&mut self, data: &[u8]) -> Res<Act> {
        let (id, body) = packet_id(data)?;
        let p = self.proto;
        if self.s2c != Phase::Play {
            if id == p.cfg_finish() {
                (self.s2c, self.scan, self.in_bundle) = (Phase::Play, 200, false);
            } else if id == p.cfg_disconnect() {
                self.closing = true;
            }
            return Ok(Act::Keep);
        }
        self.scan = self.scan.saturating_sub(1);
        if id == proto::BUNDLE_DELIMITER {
            self.in_bundle = !self.in_bundle;
        } else if id == p.start_config {
            self.s2c = Phase::Config;
        } else if id == p.disconnect {
            self.kicked = Some(body.to_vec());
        } else if id == p.commands {
            self.scan = 0;
            // Unchanged on an unknown layout, so that the notice is still sent.
            let names: Vec<_> = match self.is_ours("server") {
                true => self.cfg.servers.keys().map(|s| &**s).collect(),
                false => vec![],
            };
            let new = if self.cfg.announce_commands { add_commands(data, p, &names, self.is_admin()) } else { None };
            return Ok(Act::Replace(new.unwrap_or_else(|| data.to_vec())));
        } else if self.cfg.bungee_channel && bungee::is_message(data, p.payload_c) {
            self.requests.push(data[bungee::PREFIX..].to_vec());
            return Ok(Act::Drop);
        }
        Ok(Act::Keep)
    }

    fn client_to_server(&mut self, client: &mut Conn, backend: &mut Option<Backend>) -> Res<()> {
        let zipped = client.comp.is_some();
        let (mut pos, mut tmp) = (client.rpos, vec![]);
        self.budget.refill(&self.cfg);
        while let Some(f) = parse_frame(&client.rbuf, pos, zipped, MAX_FRAME)? {
            pos = f.raw.end;
            let mut data = &client.rbuf[f.data.clone()];
            if !self.budget.spend([1, f.raw.len(), f.zlen.max(data.len())]) {
                self.abuse = Some("通信量が多すぎます");
            }
            if self.abuse.is_some() {
                break;
            }
            // Vanilla limits serverbound plugin messages to 32 KiB, so a spoofed
            // BungeeCord reply always fits in what is looked at here.
            let look = f.zlen <= bungee::MAX;
            // Vanilla servers reject packets compressed below their threshold.
            let copy = backend.as_ref().is_some_and(|b| match b.conn.comp {
                Some(t) => zipped && (f.zlen == 0 || f.zlen >= t),
                None => !zipped,
            });
            if f.zlen > 0 && (look || !copy) {
                tmp.clear();
                inflate(&mut tmp, data, f.zlen)?;
                data = &tmp;
            }
            let was = self.c2s;
            if look && !self.inspect_c2s(data, backend)? {
                continue;
            }
            let Some(b) = backend.as_mut().filter(|b| !b.hold && self.c2s != Phase::WaitAck) else { continue };
            if copy {
                b.conn.out().extend_from_slice(&client.rbuf[f.raw]);
            } else {
                b.conn.send(data);
            }
            if was == Phase::Config && self.c2s == Phase::Play && self.cfg.bungee_channel {
                // Fabric servers only send on channels the client side announced.
                b.conn.send(&bungee::packet(self.proto.payload_s, "minecraft:register", bungee::CHANNEL.as_bytes()));
            }
        }
        client.rpos = pos;
        client.compact();
        Ok(())
    }

    /// Returns whether the packet should be passed on.
    fn inspect_c2s(&mut self, data: &[u8], backend: &mut Option<Backend>) -> Res<bool> {
        let (id, body) = packet_id(data)?;
        let p = self.proto;
        match self.c2s {
            Phase::WaitAck => {
                if id == p.config_ack {
                    self.c2s = Phase::Config;
                    if let Some(b) = backend {
                        b.begin(p, self.client_info.as_deref(), self.brand.as_deref());
                    }
                }
                return Ok(false);
            }
            Phase::Config => {
                if id == p.cfg_finish() {
                    self.c2s = Phase::Play;
                } else if id == proto::CFG_CLIENT_INFO {
                    self.client_info = Some(body.to_vec());
                } else if id == p.cfg_custom_payload_s() && Reader(body).str(32767)? == "minecraft:brand" {
                    self.brand = Some(body.to_vec());
                }
            }
            Phase::Play => {
                if id == p.config_ack {
                    self.c2s = Phase::Config;
                } else if bungee::is_message(data, p.payload_s) {
                    return Ok(false); // only the proxy may answer on this channel
                } else if id == p.client_info {
                    self.client_info = Some(body.to_vec());
                } else if id == p.chat_command || Some(id) == p.signed_command() {
                    return self.typed_command(id, body, backend);
                } else if id == p.tab_complete() {
                    match self.tab_gap.check(&self.cfg.tab_rate) {
                        Pace::Fine => {}
                        Pace::TooFast => return Ok(false),
                        Pace::Kick => self.abuse = Some("補完の要求が多すぎます"),
                    }
                    let mut r = Reader(body);
                    let (transaction, input) = (r.varint()?, r.str(32767)?);
                    let line = input.strip_prefix('/').unwrap_or(input);
                    let admin = admin::IN_GAME.iter().any(|c| line.strip_prefix(c).is_some_and(|r| r.starts_with(' ')));
                    if admin && self.is_admin() {
                        self.replies.push(admin::suggest(&self.sh, p.suggestions(), transaction, input));
                        return Ok(false);
                    }
                }
            }
        }
        Ok(true)
    }

    /// Returns whether the command should be passed on to the server.
    fn typed_command(&mut self, id: i32, body: &[u8], backend: &mut Option<Backend>) -> Res<bool> {
        self.cfg = self.sh.cfg(); // permissions may have changed
        let mut r = Reader(body);
        let line = r.str(32767)?;
        if self.cfg.log_commands {
            crate::log!("{} がコマンドを実行: /{line}", self.who.profile.name);
        }
        let pace = self.command_gap.check(&self.cfg.command_rate);
        if pace == Pace::Kick {
            self.abuse = Some("コマンドの送りすぎです");
            return Ok(false);
        }
        // Signed commands also acknowledge chat messages, so the server needs
        // them all. None of the proxy's commands is signed.
        if id != self.proto.chat_command {
            return Ok(true);
        }
        match pace {
            Pace::Fine if self.is_ours(line) => self.commands.push(line.into()),
            Pace::TooFast if !self.cfg.forward_limited_commands => {}
            _ => return Ok(true),
        }
        if self.proto.version < 766 {
            self.keep_chat_in_sync(r, backend)?;
        }
        Ok(false)
    }

    /// Before 1.20.5 every command also acknowledged chat messages. Pass that
    /// part on, or the server's count drifts and it kicks the player later.
    fn keep_chat_in_sync(&self, mut r: Reader, backend: &mut Option<Backend>) -> Res<()> {
        r.take(16)?; // timestamp, salt
        for _ in 0..r.varint()? {
            r.str(16)?;
            r.take(256)?;
        }
        let seen = r.varint()?;
        if let Some(b) = backend.as_mut().filter(|b| seen > 0 && !b.hold) {
            let mut p = vec![];
            put_varint(&mut p, self.proto.chat_ack);
            put_varint(&mut p, seen);
            b.conn.send(&p);
        }
        Ok(())
    }
}

/// Adds the proxy's commands to the server's command tree for tab completion.
///
/// Servers write the root node first, so the new nodes can be linked there and
/// appended at the end without understanding any other node.
fn add_commands(data: &[u8], p: &Proto, servers: &[&str], admin: bool) -> Option<Vec<u8>> {
    let mut r = Reader(data);
    let id = r.varint().ok()?;
    let count = r.varint().ok()?;
    let flags = r.u8().ok()?;
    if flags != 0 || data.last() != Some(&0) {
        return None;
    }
    let children = usize::try_from(r.varint().ok()?).ok()?;
    let before = r.0;
    for _ in 0..children {
        r.varint().ok()?;
    }
    let children_raw = &before[..before.len() - r.0.len()];
    let rest = r.0.split_last()?.1;

    const EXECUTABLE: u8 = 4;
    let (mut nodes, mut added, mut top) = (vec![], 0, vec![]);
    let mut literal = |nodes: &mut Vec<u8>, name: &str, children: &[i32]| {
        nodes.push(1 | EXECUTABLE);
        put_varint(nodes, children.len() as i32);
        children.iter().for_each(|c| put_varint(nodes, *c));
        put_str(nodes, name);
        added += 1;
        count + added - 1
    };
    if !servers.is_empty() {
        let names: Vec<_> = servers.iter().map(|s| literal(&mut nodes, s, &[])).collect();
        top.push(literal(&mut nodes, "server", &names));
    }
    top.push(literal(&mut nodes, "glist", &[]));
    if admin {
        let argument = top[top.len() - 1] + 1;
        top.extend((1..).zip(admin::IN_GAME).map(|(i, _)| argument + i));
        // One free text argument; the client asks the proxy for completions.
        nodes.extend_from_slice(&[2 | EXECUTABLE | 0x10, 0]);
        put_str(&mut nodes, "args");
        nodes.extend_from_slice(p.free_text());
        added += 1;
        for name in admin::IN_GAME {
            nodes.extend_from_slice(&[1 | EXECUTABLE, 1]);
            put_varint(&mut nodes, argument);
            put_str(&mut nodes, name);
            added += 1;
        }
    }

    let mut out = Vec::with_capacity(data.len() + nodes.len() + 32);
    put_varint(&mut out, id);
    put_varint(&mut out, count + added);
    out.push(flags);
    put_varint(&mut out, (children + top.len()) as i32);
    out.extend_from_slice(children_raw);
    top.iter().for_each(|i| put_varint(&mut out, *i));
    out.extend_from_slice(rest);
    out.extend_from_slice(&nodes);
    put_varint(&mut out, 0); // root index
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_are_added_to_root() {
        // id 0x10; root -> [1]; literal "hi"
        let data = [0x10, 2, 0, 1, 1, 5, 0, 2, b'h', b'i', 0];
        let p = proto::find(777).unwrap();
        let got = add_commands(&data, p, &["a", "b"], false).unwrap();
        let want: Vec<u8> = [
            &[0x10, 6, 0, 3, 1, 4, 5, 5, 0, 2][..], b"hi",
            &[5, 0, 1], b"a", &[5, 0, 1], b"b", &[5, 2, 2, 3, 6], b"server", &[5, 0, 5], b"glist", &[0],
        ].concat();
        assert_eq!(got, want);
        let got = add_commands(&data, p, &[], true).unwrap();
        // glist 2, argument 3, commands 4 to 6
        assert_eq!(got[..9], [0x10, 7, 0, 5, 1, 2, 4, 5, 6]);
        assert!(got.ends_with(b"\x05\x01\x03\x08velocity\0"));
        assert!(add_commands(&[0x10, 1, 0], p, &[], false).is_none());
    }

    #[test]
    fn pace_and_budget() {
        let rate = |ms, kick_after| Rate { gap: Duration::from_millis(ms), kick_after };
        let mut g = Gap::default();
        let r = rate(60_000, 2);
        assert_eq!([(); 4].map(|_| g.check(&r)), [Pace::Fine, Pace::TooFast, Pace::TooFast, Pace::Kick]);
        let mut g = Gap::default();
        assert_eq!([(); 2].map(|_| g.check(&rate(0, 1))), [Pace::Fine, Pace::Fine]);

        let mut b = Budget { left: [10.0, f64::INFINITY, 5.0], at: Instant::now() };
        assert!(b.spend([10, 1 << 30, 5]) && !b.spend([1, 0, 0]));
    }
}
