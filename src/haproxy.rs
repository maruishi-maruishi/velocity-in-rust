//! HAProxy PROXY protocol (versions 1 and 2): the load balancer in front of
//! the proxy tells the player's real address before the game data starts.

use crate::conn::Conn;
use crate::wire::Res;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

const V2: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";

/// `None`: the balancer itself connected, e.g. as a health check.
pub async fn read(c: &mut Conn) -> Res<Option<SocketAddr>> {
    loop {
        if let Some((n, addr)) = parse(&c.rbuf[c.rpos..])? {
            c.rpos += n;
            c.compact();
            return Ok(addr);
        }
        c.more().await?;
    }
}

/// Returns `(header length, source address)`, or `None` if more data is needed.
fn parse(b: &[u8]) -> Res<Option<(usize, Option<SocketAddr>)>> {
    let starts = |sig: &[u8]| b.iter().zip(sig).all(|(a, b)| a == b);
    if starts(V2) {
        let Some(head) = b.get(..16) else { return Ok(None) };
        if head[12] >> 4 != 2 {
            return Err("bad PROXY version".into());
        }
        let end = 16 + u16::from_be_bytes([head[14], head[15]]) as usize;
        let Some(body) = b.get(16..end) else { return Ok(None) };
        let port = |at: usize| Some(u16::from_be_bytes(body.get(at..at + 2)?.try_into().ok()?));
        let addr = match (head[12] & 15, head[13] >> 4) {
            (0, _) => None,
            (1, 1) => (|| Some(SocketAddr::new(Ipv4Addr::from(<[u8; 4]>::try_from(body.get(..4)?).ok()?).into(), port(8)?)))(),
            (1, 2) => (|| Some(SocketAddr::new(Ipv6Addr::from(<[u8; 16]>::try_from(body.get(..16)?).ok()?).into(), port(32)?)))(),
            (1, _) => None,
            _ => return Err("bad PROXY command".into()),
        };
        return Ok(Some((end, addr)));
    }
    if !starts(b"PROXY ") {
        return Err("no PROXY header".into());
    }
    let Some(end) = b.iter().take(107).position(|c| *c == b'\n') else {
        return if b.len() >= 107 { Err("PROXY header too long".into()) } else { Ok(None) };
    };
    let line = std::str::from_utf8(&b[..end]).map_err(|_| "bad PROXY header")?;
    let f: Vec<_> = line.split_whitespace().collect();
    let addr = match f[..] {
        ["PROXY", "TCP4" | "TCP6", ip, _, port, _] => {
            let ip: IpAddr = ip.parse().map_err(|_| "bad PROXY address")?;
            Some(SocketAddr::new(ip, port.parse().map_err(|_| "bad PROXY port")?))
        }
        ["PROXY", "UNKNOWN", ..] => None,
        _ => return Err("bad PROXY header".into()),
    };
    Ok(Some((end + 1, addr)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_versions() {
        let v1 = b"PROXY TCP4 1.2.3.4 5.6.7.8 1000 25565\r\nrest";
        assert_eq!(parse(v1).unwrap(), Some((39, Some("1.2.3.4:1000".parse().unwrap()))));
        assert_eq!(parse(&v1[..20]).unwrap(), None);
        let v2 = [&V2[..], &[0x21, 0x11, 0, 12, 1, 2, 3, 4, 5, 6, 7, 8, 3, 232, 0, 1, 9]].concat();
        assert_eq!(parse(&v2).unwrap(), Some((28, Some("1.2.3.4:1000".parse().unwrap()))));
        assert_eq!(parse(&v2[..27]).unwrap(), None);
        assert_eq!(parse(b"PROXY UNKNOWN\r\n").unwrap(), Some((15, None)));
        for bad in [&b"\x10\0"[..], b"PROXY TCP4 x y 1 2\r\n", b"PROXY\r\n\r\n", &[b'a'; 200]] {
            assert!(parse(bad).is_err());
        }
    }
}
