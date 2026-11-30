//! Minimal STUN client (RFC 5389 subset): Binding Request with the magic
//! cookie 0x2112A442 and a random 16-byte transaction id, XOR-MAPPED-ADDRESS
//! (IPv4/IPv6) parsing. Timeout 500 ms, 2 retransmits.

use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::time::Duration;

use fj_protocol::error::{ErrorCode, Result};

pub const MAGIC_COOKIE: u32 = 0x2112_A442;
pub const STUN_TIMEOUT: Duration = Duration::from_millis(500);
pub const STUN_RETRIES: usize = 2;

/// Binding Request (20 bytes): type 0x0001, len 0, cookie, txid.
fn binding_request(txid: &[u8; 12]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(20);
    msg.extend_from_slice(&0x0001u16.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
    msg.extend_from_slice(txid);
    msg
}

fn io_err(ctx: &str, e: std::io::Error) -> fj_protocol::Error {
    fj_protocol::Error::new(ErrorCode::IceFailed, format!("{ctx}: {e}"))
}

/// `host` and port of a STUN URL for the UDP probe: what an ICE server list
/// carries — `stun:` and `stuns:` schemes (RFC 7064), a bracketed or bare
/// IPv6 literal, an optional `?transport=` parameter — and port 3478 unless
/// written. `None` when the URL names no server.
///
/// `stuns:` is probed as `stun:`: the Binding Request is the same on the
/// wire and an answer proves UDP works just the same; only the TLS path
/// stays untested.
fn parse_stun_url(url: &str) -> Option<(String, u16)> {
    let rest = url
        .strip_prefix("stuns:")
        .or_else(|| url.strip_prefix("stun:"))
        .unwrap_or(url);
    // parameters and a fragment describe the server, they do not name it
    let rest = rest.split(['?', '#']).next().unwrap_or("");
    let (host, port) = if let Some(literal) = rest.strip_prefix('[') {
        // [v6] or [v6]:port
        let (host, after) = literal.split_once(']')?;
        (host, after.strip_prefix(':'))
    } else if rest.matches(':').count() > 1 {
        // a bare IPv6 literal: more colons than a host:port pair has
        (rest, None)
    } else {
        match rest.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (rest, None),
        }
    };
    if host.is_empty() {
        return None;
    }
    let port = match port {
        None => 3478,
        Some(p) => p.parse().ok()?,
    };
    Some((host.to_string(), port))
}

/// Probe one STUN server; None on timeout/failure after retries. Every
/// address the name resolves to is tried in turn (the first to answer wins)
/// over a socket of its own family.
pub fn stun_probe_one(url: &str) -> Option<SocketAddr> {
    let (host, port) = parse_stun_url(url)?;
    let addrs = (host.as_str(), port).to_socket_addrs().ok()?;
    addrs.filter_map(|a| probe_addr(a).ok().flatten()).next()
}

fn probe_addr(server: SocketAddr) -> Result<Option<SocketAddr>> {
    // a socket of the server's family: an IPv6 server is not reachable from
    // 0.0.0.0, nor an IPv4 one from [::]
    let local = match server {
        SocketAddr::V4(_) => "0.0.0.0:0",
        SocketAddr::V6(_) => "[::]:0",
    };
    let socket = UdpSocket::bind(local).map_err(|e| crate::stun::io_err("udp bind", e))?;
    socket
        .connect(server)
        .map_err(|e| crate::stun::io_err("udp connect", e))?;
    let mut txid = [0u8; 12];
    let mut r = rand::rng();
    use rand::RngCore;
    r.fill_bytes(&mut txid);
    let req = binding_request(&txid);
    for _ in 0..=STUN_RETRIES {
        socket
            .send(&req)
            .map_err(|e| crate::stun::io_err("udp send", e))?;
        let mut buf = [0u8; 1024];
        socket.set_read_timeout(Some(STUN_TIMEOUT)).ok();
        match socket.recv_from(&mut buf) {
            Ok((n, _)) => {
                if let Some(mapped) = parse_binding_response(&buf[..n], &txid) {
                    return Ok(Some(mapped));
                }
                // wrong txid or malformed: keep retrying
            }
            Err(_) => continue,
        }
    }
    Ok(None)
}

/// Probe several servers; each entry is None when that server did not answer.
pub fn stun_probe(urls: &[String]) -> Vec<Option<SocketAddr>> {
    urls.iter().map(|u| stun_probe_one(u)).collect()
}

/// Parse a Binding Success Response and extract XOR-MAPPED-ADDRESS.
pub fn parse_binding_response(msg: &[u8], txid: &[u8; 12]) -> Option<SocketAddr> {
    if msg.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([msg[0], msg[1]]);
    if msg_type != 0x0101 {
        return None; // not a success response
    }
    let cookie = u32::from_be_bytes([msg[4], msg[5], msg[6], msg[7]]);
    if cookie != MAGIC_COOKIE || &msg[8..20] != txid {
        return None;
    }
    let mut off = 20;
    let end = msg.len();
    while off + 4 <= end {
        let atype = u16::from_be_bytes([msg[off], msg[off + 1]]);
        let alen = u16::from_be_bytes([msg[off + 2], msg[off + 3]]) as usize;
        let val = off + 4;
        if val + alen > end {
            return None;
        }
        if atype == 0x0020 && alen >= 8 {
            // XOR-MAPPED-ADDRESS: family(1) xport(2) xaddr(4|16)
            let family = msg[val + 1];
            let port =
                u16::from_be_bytes([msg[val + 2], msg[val + 3]]) ^ (MAGIC_COOKIE >> 16) as u16;
            match family {
                0x01 => {
                    let mut ip = [0u8; 4];
                    let cookie_b = MAGIC_COOKIE.to_be_bytes();
                    for i in 0..4 {
                        ip[i] = msg[val + 4 + i] ^ cookie_b[i];
                    }
                    return Some(SocketAddr::from((std::net::Ipv4Addr::from(ip), port)));
                }
                0x02 => {
                    if alen < 20 {
                        return None;
                    }
                    let mut ip = [0u8; 16];
                    let mut mask = [0u8; 16];
                    mask[..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
                    mask[4..16].copy_from_slice(&txid[..12]);
                    for i in 0..16 {
                        ip[i] = msg[val + 4 + i] ^ mask[i];
                    }
                    return Some(SocketAddr::from((std::net::Ipv6Addr::from(ip), port)));
                }
                _ => {}
            }
        }
        // attributes are padded to 4 bytes
        off = val + alen.div_ceil(4) * 4;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn xor_mapped_response(txid: &[u8; 12], ip: [u8; 4], port: u16) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(&0x0101u16.to_be_bytes());
        let attr_len = 8usize; // reserved(1) family(1) xport(2) xaddr(4)
        m.extend_from_slice(&(attr_len as u16).to_be_bytes());
        m.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
        m.extend_from_slice(txid);
        // XOR-MAPPED-ADDRESS
        m.extend_from_slice(&0x0020u16.to_be_bytes());
        m.extend_from_slice(&(attr_len as u16).to_be_bytes());
        m.push(0);
        m.push(0x01);
        let xport = port ^ (MAGIC_COOKIE >> 16) as u16;
        m.extend_from_slice(&xport.to_be_bytes());
        let cookie = MAGIC_COOKIE.to_be_bytes();
        for i in 0..4 {
            m.push(ip[i] ^ cookie[i]);
        }
        m
    }

    #[test]
    fn parses_xor_mapped_v4() {
        let txid = [7u8; 12];
        let msg = xor_mapped_response(&txid, [192, 168, 1, 42], 51234);
        let addr = parse_binding_response(&msg, &txid).expect("parsed");
        assert_eq!(addr.to_string(), "192.168.1.42:51234");
    }

    #[test]
    fn rejects_wrong_txid_and_type() {
        let txid = [7u8; 12];
        let msg = xor_mapped_response(&txid, [1, 2, 3, 4], 1);
        assert!(parse_binding_response(&msg, &[8u8; 12]).is_none());
        let mut bad = msg.clone();
        bad[1] = 0x11; // error response type
        assert!(parse_binding_response(&bad, &txid).is_none());
    }

    #[test]
    fn binding_request_shape() {
        let req = binding_request(&[1u8; 12]);
        assert_eq!(req.len(), 20);
        assert_eq!(&req[0..2], &[0x00, 0x01]);
        assert_eq!(
            u32::from_be_bytes([req[4], req[5], req[6], req[7]]),
            MAGIC_COOKIE
        );
    }

    /// A Binding Success Response naming `mapped`, either family.
    fn binding_response(txid: &[u8; 12], mapped: SocketAddr) -> Vec<u8> {
        // XOR-MAPPED-ADDRESS: reserved(1) family(1) xport(2) xaddr(4|16)
        let (family, raw, mask): (u8, Vec<u8>, Vec<u8>) = match mapped.ip() {
            std::net::IpAddr::V4(v4) => (
                0x01,
                v4.octets().to_vec(),
                MAGIC_COOKIE.to_be_bytes().to_vec(),
            ),
            std::net::IpAddr::V6(v6) => {
                let mut mask = MAGIC_COOKIE.to_be_bytes().to_vec();
                mask.extend_from_slice(txid);
                (0x02, v6.octets().to_vec(), mask)
            }
        };
        let mut attr = vec![0, family];
        attr.extend_from_slice(&(mapped.port() ^ (MAGIC_COOKIE >> 16) as u16).to_be_bytes());
        attr.extend(raw.iter().zip(&mask).map(|(b, k)| b ^ k));
        let mut m = Vec::new();
        m.extend_from_slice(&0x0101u16.to_be_bytes());
        m.extend_from_slice(&(attr.len() as u16).to_be_bytes());
        m.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
        m.extend_from_slice(txid);
        m.extend_from_slice(&0x0020u16.to_be_bytes());
        m.extend_from_slice(&(attr.len() as u16).to_be_bytes());
        m.extend_from_slice(&attr);
        m
    }

    /// Answers Binding Requests on a loopback socket until 5 s pass without
    /// one; returns the address to point a STUN URL at.
    fn fake_stun_server(local: &str) -> Option<(SocketAddr, std::thread::JoinHandle<()>)> {
        let socket = UdpSocket::bind(local).ok()?;
        socket.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
        let addr = socket.local_addr().ok()?;
        let thread = std::thread::spawn(move || {
            let mut buf = [0u8; 1024];
            while let Ok((n, from)) = socket.recv_from(&mut buf) {
                if n >= 20 && buf[0..2] == [0x00, 0x01] {
                    let txid: [u8; 12] = buf[8..20].try_into().unwrap();
                    let _ = socket.send_to(&binding_response(&txid, from), from);
                }
            }
        });
        Some((addr, thread))
    }

    #[test]
    fn parses_stun_urls() {
        let p = parse_stun_url;
        assert_eq!(
            p("stun:stun.example.com"),
            Some(("stun.example.com".into(), 3478))
        );
        assert_eq!(
            p("stun:stun.example.com:19302"),
            Some(("stun.example.com".into(), 19302))
        );
        // stuns: is probed as stun:
        assert_eq!(
            p("stuns:stun.example.com:3478"),
            p("stun:stun.example.com:3478")
        );
        // bracketed and bare IPv6 literals
        assert_eq!(
            p("stun:[2001:db8::1]:3478"),
            Some(("2001:db8::1".into(), 3478))
        );
        assert_eq!(p("stun:[2001:db8::1]"), Some(("2001:db8::1".into(), 3478)));
        assert_eq!(p("stun:2001:db8::1"), Some(("2001:db8::1".into(), 3478)));
        // parameters and a fragment do not name the server; no scheme either
        assert_eq!(
            p("stun:stun.example.com:19302?transport=udp"),
            Some(("stun.example.com".into(), 19302))
        );
        assert_eq!(
            p("stun.example.com:19302"),
            Some(("stun.example.com".into(), 19302))
        );
    }

    #[test]
    fn rejects_stun_urls_without_a_server() {
        for bad in [
            "",
            "stun:",
            "stuns:",
            "stun::3478",
            "stun:host:notaport",
            "stun:[2001:db8::1",
            "stun:[]:3478",
        ] {
            assert_eq!(parse_stun_url(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn probes_v4_and_v6_servers_in_their_own_family() {
        let (v4, v4_thread) = fake_stun_server("127.0.0.1:0").expect("loopback v4");
        let got = stun_probe_one(&format!("stun:127.0.0.1:{}", v4.port()));
        assert!(
            matches!(got, Some(a) if a.ip().is_loopback() && !a.ip().is_ipv6()),
            "v4 server answered: {got:?}"
        );
        v4_thread.join().unwrap();

        // a v6 literal used to fail at bind (0.0.0.0 cannot reach [::1])
        // and the doctor reported UDP blocked
        let Some((v6, v6_thread)) = fake_stun_server("[::1]:0") else {
            eprintln!("no IPv6 loopback on this host: v6 probe not exercised");
            return;
        };
        let got = stun_probe_one(&format!("stun:[::1]:{}", v6.port()));
        assert!(
            matches!(got, Some(a) if a.ip().is_loopback() && a.ip().is_ipv6()),
            "v6 server answered: {got:?}"
        );
        v6_thread.join().unwrap();
    }
}
