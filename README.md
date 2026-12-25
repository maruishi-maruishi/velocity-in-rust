# velocity-in-rust

A Minecraft: Java Edition proxy written in Rust. It does the same job as [Velocity](https://papermc.io/software/velocity) and reads the same `velocity.toml`, but uses a lot less CPU and memory. It doesn't run Java plugins.

This is an unofficial project, written from scratch. It isn't affiliated with PaperMC or Velocity.

Supported clients: 1.20.2 to 26.3, and 26.4.1.

It's new. So far it has been tested with scripted clients against real Fabric 26.3 servers, not with the actual game client, so try it out before putting a public server behind it. Console output, in-game messages and the comments in the default config are in Japanese.

## Setup

Build it (you need Rust and a C compiler):

```
cargo build --release
```

Run `target/release/velocity-in-rust` in an empty folder. It writes a `velocity.toml` and a `forwarding.secret`. Put your servers in `velocity.toml` and start it again. If you already have a Velocity folder, run it there instead and it will pick up your existing config.

On each Fabric server:

- install Fabric API and [FabricProxy-Lite](https://modrinth.com/mod/fabricproxy-lite)
- set `online-mode=false` in `server.properties`
- copy the contents of `forwarding.secret` into `secret` in `config/FabricProxy-Lite.toml`

Don't expose the backend ports to the internet. If everything runs on one machine, set `server-ip=127.0.0.1`.

## Commands

In game: `/server [name]` and `/glist`. Admins also get `/send`, `/alert` and `/velocity info|reload`. Admins are listed in the config and need `online-mode = true`:

```toml
[commands]
admins = ["YourName"]
```

Console: `list`, `servers`, `send <player> <server>`, `kick <player> [reason]`, `alert <message>`, `reload`, `stop`.

`send` also takes `all` or `+lobby` (everyone on lobby) instead of a player name.

## MOTD

Color codes (`&a`, `&l`), hex colors (`&#ff8800`) and the usual MiniMessage tags work, including gradients:

```toml
motd = "<gradient:#ff0000:#0000ff>My server</gradient>\n&7second line"
```

## Other client versions

Install ViaFabric, ViaVersion and ViaBackwards on the Fabric servers, not on the proxy. With a 26.3 server, clients from 1.21.1 to 26.4.1 could join and switch servers. 1.20.2 couldn't, and it fails the same way without the proxy.

## Performance

Measured on Linux (WSL2, i3-12100F, Java 25 with `-Xmx512M`), with encryption on and a fake backend. Each proxy was run twice, and the ranges cover all runs.

| | this | Velocity 4.4.1 | Velocity 4.4.2-SNAPSHOT |
|---|---|---|---|
| CPU time, relaying 160 MB | 3.2-3.8 s | 21-25 s | 8-23 s |
| CPU time, relaying 84 MB that has to be compressed | 3.2-5.8 s | 9-12 s | 5-13 s |
| CPU with 100 players (100% = one core) | 12-14% | 47% | 52-56% |
| Memory with 100 players | 7 MB | 406-408 MB | 402-419 MB |
| Median round trip | 0.12-0.15 ms | 0.12-0.16 ms | 0.13 ms |

Latency is about the same. The snapshot build varied a lot between runs, and in its best ones it moved the data faster than this proxy did, using more CPU. These are short synthetic tests, so expect different numbers on a real server.

For the best throughput, leave compression on in the backend servers and keep the proxy's `compression-threshold` equal to or higher than theirs. Packets can then be passed through without being recompressed.

## What's missing

- Java plugins
- clients older than 1.20.2
- Forge and NeoForge are untested
- `legacy` and `bungeeguard` forwarding have only been tested against a fake backend

To add a new Minecraft version, see the comment at the top of `src/proto.rs`.

## License

Copyright (C) 2026 maruishi-maruishi

GPL-3.0. See [LICENSE](LICENSE).
