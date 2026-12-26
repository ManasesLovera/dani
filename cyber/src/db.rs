//! Database exposure probe: one protocol handshake per run. No passwords
//! are sent, nothing is brute forced and no data is read.

use std::io::{Read, Write};

use serde_json::{Value, json};

use crate::net::{Net, NetArgs};
use crate::{Failure, Outcome, clean};

const MAX_REPLY: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, clap::ValueEnum)]
pub enum Service {
    Redis,
    Postgres,
    Mysql,
    Mongodb,
    Memcached,
}

impl Service {
    fn from_port(port: u16) -> Option<Service> {
        match port {
            6379 => Some(Service::Redis),
            5432 => Some(Service::Postgres),
            3306 => Some(Service::Mysql),
            27017 => Some(Service::Mongodb),
            11211 => Some(Service::Memcached),
            _ => None,
        }
    }
}

#[derive(Debug, clap::Parser)]
#[command(
    name = "dani-cyber-db",
    about = "Check an in-scope database port for unauthenticated exposure"
)]
pub struct Args {
    /// Target host name or IP address.
    pub host: String,
    /// Database port.
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
    pub port: u16,
    /// Protocol; guessed from well-known ports.
    #[arg(long, value_enum)]
    pub service: Option<Service>,
    #[command(flatten)]
    pub net: NetArgs,
}

/// What a handshake showed.
#[derive(Debug, Default, PartialEq)]
struct Posture {
    /// `None` when the handshake cannot tell.
    auth_required: Option<bool>,
    tls: Option<bool>,
    version: Option<String>,
    detail: String,
}

fn redis(reply: &[u8]) -> Option<Posture> {
    let text = String::from_utf8_lossy(reply);
    let (auth_required, detail) = if text.starts_with("+PONG") {
        (Some(false), "PING answered without authentication")
    } else if text.starts_with("-NOAUTH") {
        (Some(true), "authentication required")
    } else if text.starts_with("-DENIED") {
        (Some(true), "protected mode refuses remote clients")
    } else {
        return None;
    };
    Some(Posture {
        auth_required,
        detail: detail.to_string(),
        ..Posture::default()
    })
}

fn memcached(reply: &[u8]) -> Option<Posture> {
    let text = String::from_utf8_lossy(reply);
    let version = text.strip_prefix("VERSION ")?.lines().next()?;
    Some(Posture {
        auth_required: Some(false),
        version: Some(clean(version.trim())),
        detail: "text protocol answers without authentication".to_string(),
        ..Posture::default()
    })
}

/// MySQL/MariaDB server greeting (protocol 10). The server speaks first.
fn mysql(reply: &[u8]) -> Option<Posture> {
    let payload = reply.get(4..)?;
    if *payload.first()? == 0xff {
        return Some(Posture {
            detail: clean(&String::from_utf8_lossy(payload.get(3..)?)),
            ..Posture::default()
        });
    }
    if payload[0] != 10 {
        return None;
    }
    let end = payload[1..].iter().position(|byte| *byte == 0)? + 1;
    let version = clean(&String::from_utf8_lossy(&payload[1..end]));
    // connection id (4), auth data (8), filler (1), capability flags (2).
    let flags = payload.get(end + 14..end + 16)?;
    let tls = u16::from_le_bytes([flags[0], flags[1]]) & 0x0800 != 0;
    Some(Posture {
        tls: Some(tls),
        version: Some(version),
        detail: "server greeting received; accounts were not tried".to_string(),
        ..Posture::default()
    })
}

/// PostgreSQL startup message for user and database `postgres`.
fn postgres_startup() -> Vec<u8> {
    let mut body = 196_608u32.to_be_bytes().to_vec();
    body.extend_from_slice(b"user\0postgres\0database\0postgres\0\0");
    let mut message = (body.len() as u32 + 4).to_be_bytes().to_vec();
    message.extend(body);
    message
}

fn postgres(reply: &[u8]) -> Option<Posture> {
    match *reply.first()? {
        b'R' => {
            let code = u32::from_be_bytes(reply.get(5..9)?.try_into().ok()?);
            Some(Posture {
                auth_required: Some(code != 0),
                detail: if code == 0 {
                    "trust authentication: the postgres user logs in without a password".to_string()
                } else {
                    format!("authentication method {code} requested")
                },
                ..Posture::default()
            })
        }
        b'E' => {
            let message = reply
                .get(5..)?
                .split(|byte| *byte == 0)
                .find_map(|field| field.strip_prefix(b"M"))?;
            Some(Posture {
                auth_required: Some(true),
                detail: clean(&String::from_utf8_lossy(message)),
                ..Posture::default()
            })
        }
        _ => None,
    }
}

/// OP_MSG carrying `{listDatabases: 1, nameOnly: true, $db: "admin"}`.
fn mongodb_request() -> Vec<u8> {
    let mut elements = Vec::new();
    elements.extend_from_slice(b"\x10listDatabases\0");
    elements.extend_from_slice(&1i32.to_le_bytes());
    elements.extend_from_slice(b"\x08nameOnly\0\x01");
    elements.extend_from_slice(b"\x02$db\0");
    elements.extend_from_slice(&6i32.to_le_bytes());
    elements.extend_from_slice(b"admin\0");
    let mut document = (elements.len() as i32 + 5).to_le_bytes().to_vec();
    document.extend(elements);
    document.push(0);
    let mut message = (document.len() as i32 + 21).to_le_bytes().to_vec();
    message.extend_from_slice(&1i32.to_le_bytes()); // request id
    message.extend_from_slice(&0i32.to_le_bytes()); // response to
    message.extend_from_slice(&2013i32.to_le_bytes()); // OP_MSG
    message.extend_from_slice(&0u32.to_le_bytes()); // flags
    message.push(0); // body section
    message.extend(document);
    message
}

/// Reads only the `ok` field; database names are never reported.
fn mongodb(reply: &[u8]) -> Option<Posture> {
    if i32::from_le_bytes(reply.get(12..16)?.try_into().ok()?) != 2013 {
        return None;
    }
    let document = reply.get(21..)?;
    let find = |needle: &[u8]| {
        document
            .windows(needle.len())
            .position(|window| window == needle)
            .map(|index| index + needle.len())
    };
    let ok = if let Some(at) = find(b"\x01ok\0") {
        f64::from_le_bytes(document.get(at..at + 8)?.try_into().ok()?) == 1.0
    } else {
        let at = find(b"\x10ok\0")?;
        i32::from_le_bytes(document.get(at..at + 4)?.try_into().ok()?) == 1
    };
    Some(Posture {
        auth_required: Some(!ok),
        detail: if ok {
            "listDatabases succeeds without authentication".to_string()
        } else {
            "listDatabases is refused without authentication".to_string()
        },
        ..Posture::default()
    })
}

/// Reads one reply, stopping when `complete` or the peer stops sending.
fn read_reply(stream: &mut impl Read, complete: impl Fn(&[u8]) -> bool) -> Vec<u8> {
    let mut data = Vec::new();
    let mut buffer = [0u8; 4096];
    while data.len() < MAX_REPLY {
        match stream.read(&mut buffer) {
            Ok(0) | Err(_) => break,
            Ok(read) => data.extend_from_slice(&buffer[..read]),
        }
        if complete(&data) {
            break;
        }
    }
    data
}

fn line(data: &[u8]) -> bool {
    data.contains(&b'\n')
}

fn probe(net: &Net, host: &str, port: u16, service: Service) -> Result<Option<Posture>, Failure> {
    let mut tunnel = net.connect(host, port)?;
    let stream = &mut tunnel.stream;
    let io = |err: std::io::Error| Failure::Failed(format!("probe failed: {err}"));
    Ok(match service {
        Service::Redis => {
            stream.write_all(b"PING\r\n").map_err(io)?;
            redis(&read_reply(stream, line))
        }
        Service::Memcached => {
            stream.write_all(b"version\r\n").map_err(io)?;
            memcached(&read_reply(stream, line))
        }
        Service::Mysql => mysql(&read_reply(stream, |data| {
            data.len() >= 4
                && data.len() - 4 >= u32::from_le_bytes([data[0], data[1], data[2], 0]) as usize
        })),
        Service::Postgres => {
            // SSLRequest first: one byte says whether TLS is offered.
            stream
                .write_all(&[0, 0, 0, 8, 4, 210, 22, 47])
                .map_err(io)?;
            let mut answer = [0u8; 1];
            stream.read_exact(&mut answer).map_err(io)?;
            match answer[0] {
                b'S' => Some(Posture {
                    tls: Some(true),
                    detail: "TLS offered; authentication was not probed".to_string(),
                    ..Posture::default()
                }),
                b'N' => {
                    stream.write_all(&postgres_startup()).map_err(io)?;
                    postgres(&read_reply(stream, |data| data.len() >= 9)).map(|posture| Posture {
                        tls: Some(false),
                        ..posture
                    })
                }
                _ => None,
            }
        }
        Service::Mongodb => {
            stream.write_all(&mongodb_request()).map_err(io)?;
            mongodb(&read_reply(stream, |data| {
                data.get(..4).is_some_and(|length| {
                    let length = i32::from_le_bytes([length[0], length[1], length[2], length[3]]);
                    data.len() >= length.max(0) as usize
                })
            }))
        }
    })
}

pub fn run(args: &Args) -> Result<Outcome, Failure> {
    let service = args
        .service
        .or_else(|| Service::from_port(args.port))
        .ok_or_else(|| {
            Failure::Refused(format!(
                "port {} has no well-known database service; pass --service",
                args.port
            ))
        })?;
    let net = Net::open(&args.net, None, None)?;
    let name = format!("{service:?}").to_ascii_lowercase();
    let report: Value = match probe(&net, &args.host, args.port, service)? {
        Some(posture) => json!({
            "host": args.host,
            "port": args.port,
            "service": name,
            "recognized": true,
            "auth_required": posture.auth_required,
            "tls": posture.tls,
            "version": posture.version,
            "detail": posture.detail,
        }),
        None => json!({
            "host": args.host,
            "port": args.port,
            "service": name,
            "recognized": false,
            "detail": "port is open but the reply does not match the protocol",
        }),
    };
    Ok(Outcome::ok(report))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_redis_and_memcached_replies() {
        assert_eq!(redis(b"+PONG\r\n").unwrap().auth_required, Some(false));
        assert_eq!(redis(b"-NOAUTH x\r\n").unwrap().auth_required, Some(true));
        assert!(redis(b"HTTP/1.1 200 OK").is_none());
        let found = memcached(b"VERSION 1.6.9\r\n").unwrap();
        assert_eq!(found.version.as_deref(), Some("1.6.9"));
        assert!(memcached(b"ERROR\r\n").is_none());
    }

    #[test]
    fn parses_mysql_greeting() {
        let mut payload = vec![10];
        payload.extend_from_slice(b"8.4.0\0");
        payload.extend_from_slice(&[1, 0, 0, 0]);
        payload.extend_from_slice(b"abcdefgh\0");
        payload.extend_from_slice(&0x0800u16.to_le_bytes());
        let mut packet = vec![payload.len() as u8, 0, 0, 0];
        packet.extend(payload);
        let found = mysql(&packet).unwrap();
        assert_eq!(found.version.as_deref(), Some("8.4.0"));
        assert_eq!(found.tls, Some(true));
        assert!(mysql(&packet[..10]).is_none());
        assert!(mysql(b"").is_none());
    }

    #[test]
    fn parses_postgres_replies() {
        let trust = [b'R', 0, 0, 0, 8, 0, 0, 0, 0];
        assert_eq!(postgres(&trust).unwrap().auth_required, Some(false));
        let scram = [b'R', 0, 0, 0, 8, 0, 0, 0, 10];
        assert_eq!(postgres(&scram).unwrap().auth_required, Some(true));
        let error = b"E\0\0\0\x20SFATAL\0Mno pg_hba.conf entry\0\0";
        assert_eq!(postgres(error).unwrap().detail, "no pg_hba.conf entry");
        assert!(postgres(b"R\0").is_none());
        assert_eq!(
            postgres_startup()[..4],
            (postgres_startup().len() as u32).to_be_bytes()
        );
    }

    #[test]
    fn mongodb_request_is_framed_and_replies_are_read() {
        let request = mongodb_request();
        assert_eq!(
            i32::from_le_bytes(request[..4].try_into().unwrap()) as usize,
            request.len()
        );
        let mut reply = request[..21].to_vec();
        reply.extend_from_slice(b"\x11\0\0\0\x01ok\0");
        reply.extend_from_slice(&1f64.to_le_bytes());
        reply.push(0);
        assert_eq!(mongodb(&reply).unwrap().auth_required, Some(false));
        assert!(mongodb(b"short").is_none());
    }
}
