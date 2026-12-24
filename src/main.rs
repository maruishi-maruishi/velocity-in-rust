//! velocity-in-rust: an unofficial, small, fast Minecraft: Java Edition proxy.

mod admin;
mod backend;
mod bungee;
mod config;
mod conn;
mod crypto;
mod haproxy;
mod login;
mod motd;
mod proto;
mod query;
mod session;
mod status;
mod wire;

use config::Config;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpSocket};
use tokio::sync::mpsc::UnboundedSender;

#[macro_export]
macro_rules! log {
    ($($t:tt)*) => { $crate::print_log(format_args!($($t)*)) };
}

pub fn print_log(m: std::fmt::Arguments) {
    use std::io::Write;
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    // Control characters could come from other servers' messages.
    let m = m.to_string().replace(|c: char| c.is_control(), " ");
    let _ = writeln!(std::io::stdout(), "[{:02}:{:02}:{:02}Z] {m}", t / 3600 % 24, t / 60 % 60, t % 60);
}

/// Requests from the console or from other sessions to a player's task.
pub enum Cmd {
    Kick(String),
    Say(String),
    Send(Arc<str>),
    /// Ready-made chat component.
    SayJson(serde_json::Value),
    KickJson(serde_json::Value),
    /// BungeeCord message for the server this player is on.
    Bungee(Arc<[u8]>),
}

pub struct Player {
    pub id: u64,
    pub uuid: u128,
    pub name: Arc<str>,
    pub server: Arc<str>,
    pub addr: (String, u16),
    pub tx: UnboundedSender<Cmd>,
}

/// Server list responses of backends: when they were fetched, and the result.
type Pings = HashMap<(Arc<str>, i32), (Instant, Option<Arc<serde_json::Value>>)>;

pub struct Shared {
    cfg: RwLock<Arc<Config>>,
    path: PathBuf,
    pub started: Instant,
    pings: Mutex<Pings>,
    pub rsa: Arc<rsa::RsaPrivateKey>,
    pub rsa_public: Vec<u8>,
    pub session_id: u128,
    pub http: ureq::Agent,
    players: Mutex<HashMap<u128, Player>>,
    recent: Mutex<HashMap<IpAddr, Instant>>,
    ids: AtomicU64,
}

impl Shared {
    fn new(cfg: Config, path: PathBuf) -> Shared {
        use rsa::pkcs8::EncodePublicKey;
        // The protocol up to 26.3 fixes the key size at 1024 bits.
        let rsa = rsa::RsaPrivateKey::new(&mut rand::rngs::OsRng, 1024).expect("RSA key generation");
        Shared {
            rsa_public: rsa.to_public_key().to_public_key_der().expect("RSA key encoding").into_vec(),
            rsa: Arc::new(rsa),
            session_id: rand::random(),
            http: ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(10))).build().into(),
            players: Default::default(),
            recent: Default::default(),
            ids: AtomicU64::new(1),
            cfg: RwLock::new(Arc::new(cfg)),
            path,
            started: Instant::now(),
            pings: Default::default(),
        }
    }

    /// The current configuration; `reload` replaces it as a whole.
    pub fn cfg(&self) -> Arc<Config> {
        self.cfg.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Reads the file again. Returns the changed settings that need a restart.
    pub fn reload(&self) -> Result<Option<String>, String> {
        let new = Config::load(&self.path)?;
        let changed = self.cfg().needs_restart(&new);
        warn(&new);
        *self.cfg.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(new);
        self.pings().clear();
        Ok(changed)
    }

    pub fn pings(&self) -> MutexGuard<'_, Pings> {
        self.pings.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn players(&self) -> MutexGuard<'_, HashMap<u128, Player>> {
        self.players.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn next_id(&self) -> u64 {
        self.ids.fetch_add(1, Ordering::Relaxed)
    }

    /// Limits how often one address may log in.
    pub fn allow_login(&self, ip: IpAddr) -> bool {
        let gap = self.cfg().login_ratelimit;
        if gap.is_zero() {
            return true;
        }
        let mut m = self.recent.lock().unwrap_or_else(|e| e.into_inner());
        if m.len() >= 1024 {
            m.retain(|_, t| t.elapsed() < gap);
        }
        if m.get(&ip).is_some_and(|t| t.elapsed() < gap) {
            return false;
        }
        m.insert(ip, Instant::now());
        true
    }

    pub fn summary(&self) -> String {
        let players = self.players();
        let mut s = format!("{}人が接続中", players.len());
        for server in self.cfg().servers.keys() {
            let mut names: Vec<_> = players.values().filter(|p| p.server == *server).map(|p| &*p.name).collect();
            names.sort_unstable();
            if !names.is_empty() {
                s += &format!(" / {server} ({}): {}", names.len(), names.join(", "));
            }
        }
        s
    }
}

fn main() {
    if let Err(e) = start() {
        log!("エラー: {e}");
        std::process::exit(1);
    }
}

fn start() -> Result<(), String> {
    let path = match std::env::args().nth(1) {
        Some(p) => PathBuf::from(p),
        None => {
            let own = PathBuf::from("velocity.toml");
            if !own.exists() {
                std::fs::write(&own, config::DEFAULT).map_err(|e| e.to_string())?;
                log!("velocity.toml を作成しました。サーバーのアドレスを書き換えてください");
            }
            own
        }
    };
    let cfg = Config::load(&path)?;
    log!("設定: {}", path.display());
    let _ = conn::LEVEL.set(cfg.compression_level);
    let mut rt = tokio::runtime::Builder::new_multi_thread();
    if cfg.threads > 0 {
        rt.worker_threads(cfg.threads);
    }
    rt.enable_all().build().map_err(|e| e.to_string())?.block_on(serve(Arc::new(Shared::new(cfg, path))))
}

fn warn(cfg: &Config) {
    if !cfg.online_mode {
        log!("警告: online-mode=false です。誰でも好きな名前で入れます");
    }
    if cfg.haproxy {
        log!("警告: haproxy-protocol=true です。ロードバランサー以外から接続できないようにしてください");
    }
    if cfg.forwarding == config::Forwarding::Legacy {
        log!("警告: legacy 転送には確認の仕組みがありません。裏のサーバーに外から接続できないようにしてください");
    }
}

fn listen(addr: SocketAddr, cfg: &Config) -> std::io::Result<TcpListener> {
    let s = if addr.is_ipv4() { TcpSocket::new_v4() } else { TcpSocket::new_v6() }?;
    #[cfg(unix)]
    {
        s.set_reuseaddr(true)?;
        s.set_reuseport(cfg.reuse_port)?;
    }
    s.bind(addr)?;
    #[cfg(target_os = "linux")]
    if cfg.fast_open {
        use std::os::fd::AsRawFd;
        let queue: libc::c_int = 256;
        // SAFETY: the socket is open and `queue` outlives the call.
        let r = unsafe {
            let size = std::mem::size_of_val(&queue) as libc::socklen_t;
            libc::setsockopt(s.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_FASTOPEN, (&raw const queue).cast(), size)
        };
        if r != 0 {
            log!("tcp-fast-open を使えません: {}", std::io::Error::last_os_error());
        }
    }
    #[cfg(not(target_os = "linux"))]
    if cfg.fast_open || cfg.reuse_port {
        log!("tcp-fast-open と enable-reuse-port は Linux 用なので、使いません");
    }
    s.listen(1024)
}

async fn accept(sh: Arc<Shared>, listener: TcpListener) {
    loop {
        match listener.accept().await {
            Ok((stream, addr)) => drop(tokio::spawn(login::handle(sh.clone(), stream, addr))),
            Err(e) => {
                log!("accept: {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

async fn serve(sh: Arc<Shared>) -> Result<(), String> {
    let cfg = sh.cfg();
    let bad = |e: std::io::Error| format!("{}: {e}", cfg.bind);
    let addr = tokio::net::lookup_host(&cfg.bind).await.map_err(bad)?.next().ok_or("bind のアドレスが見つかりません")?;
    let n = if cfg.reuse_port && cfg!(target_os = "linux") { tokio::runtime::Handle::current().metrics().num_workers() } else { 1 };
    let listeners = (0..n).map(|_| listen(addr, &cfg)).collect::<Result<Vec<_>, _>>().map_err(bad)?;
    if let Some((port, map)) = &cfg.query {
        tokio::spawn(query::serve(sh.clone(), query::bind(&cfg.bind, *port).await?, map.clone()));
    }
    log!("velocity-in-rust {} が {} で待ち受け中 (対応: {})", env!("CARGO_PKG_VERSION"), cfg.bind, proto::RANGE);
    warn(&cfg);
    let accepting: Vec<_> = listeners.into_iter().map(|l| tokio::spawn(accept(sh.clone(), l))).collect();
    let (stop, mut stopped) = tokio::sync::mpsc::unbounded_channel();
    let console_sh = sh.clone();
    std::thread::spawn(move || console(&console_sh, stop));

    tokio::select! {
        Some(()) = stopped.recv() => {} // never, if stdin is closed, e.g. as a service
        _ = shutdown_signal() => {}
    }
    accepting.iter().for_each(|a| a.abort());
    log!("停止しています...");
    for p in sh.players().values() {
        let _ = p.tx.send(Cmd::Kick("プロキシを停止しました".into()));
    }
    for _ in 0..30 {
        if sh.players().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).unwrap();
        tokio::select! { _ = term.recv() => {}, _ = tokio::signal::ctrl_c() => {} }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}

fn console(sh: &Shared, stop: UnboundedSender<()>) {
    for line in std::io::stdin().lines().map_while(Result::ok) {
        let line = line.trim().trim_start_matches('/');
        match line {
            "" => {}
            "stop" | "end" | "shutdown" => {
                let _ = stop.send(());
                return;
            }
            _ => log!("{}", admin::run(sh, line, None).unwrap_or(admin::HELP.into())),
        }
    }
}
