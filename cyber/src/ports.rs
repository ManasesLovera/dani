//! TCP reachability and passive banner grab: nothing is sent to the target.

use std::io::{ErrorKind, Read};
use std::time::Duration;

use serde_json::json;

use crate::net::{Net, NetArgs};
use crate::{Failure, Outcome, clean};

const MAX_PORTS: usize = 1024;
const BANNER_WAIT: Duration = Duration::from_secs(2);

#[derive(Debug, clap::Parser)]
#[command(
    name = "dani-cyber-ports",
    about = "Check TCP reachability of in-scope ports and grab banners"
)]
pub struct Args {
    /// Target host name or IP address.
    pub host: String,
    /// Ports and ranges, for example 22,80,8000-8010.
    #[arg(long)]
    pub ports: String,
    #[command(flatten)]
    pub net: NetArgs,
}

/// Parses `22,80,8000-8010` into a sorted, deduplicated list.
pub fn parse_ports(spec: &str) -> Result<Vec<u16>, String> {
    let mut ports = Vec::new();
    for part in spec.split(',') {
        let part = part.trim();
        let number = |text: &str| {
            text.trim()
                .parse::<u16>()
                .ok()
                .filter(|port| *port > 0)
                .ok_or_else(|| format!("invalid port {text:?}"))
        };
        let (start, end) = match part.split_once('-') {
            Some((start, end)) => (number(start)?, number(end)?),
            None => (number(part)?, number(part)?),
        };
        if start > end {
            return Err(format!("invalid port range {part:?}"));
        }
        if ports.len() + usize::from(end - start) >= MAX_PORTS {
            return Err(format!("at most {MAX_PORTS} ports per run"));
        }
        ports.extend(start..=end);
    }
    ports.sort_unstable();
    ports.dedup();
    Ok(ports)
}

pub fn run(args: &Args) -> Result<Outcome, Failure> {
    let ports = parse_ports(&args.ports).map_err(Failure::Refused)?;
    let net = Net::open(&args.net, None, None)?;
    // Refuse the whole run before probing anything out of scope.
    for port in &ports {
        net.require_port(&args.host, *port)?;
    }
    let mut results = Vec::new();
    let mut stopped = None;
    for port in ports {
        match net.connect(&args.host, port) {
            Ok(mut tunnel) => {
                let banner = tunnel
                    .stream
                    .set_read_timeout(Some(BANNER_WAIT.min(net.timeout())))
                    .ok()
                    .and_then(|()| {
                        let mut buffer = [0u8; 512];
                        match tunnel.stream.read(&mut buffer) {
                            Ok(0) => None,
                            Ok(read) => {
                                Some(clean(String::from_utf8_lossy(&buffer[..read]).trim()))
                            }
                            Err(_) => None,
                        }
                    });
                results.push(json!({"port": port, "state": "open", "banner": banner}));
            }
            Err(Failure::Failed(reason)) => {
                let state = if reason.contains("timed out")
                    || reason.contains(&ErrorKind::TimedOut.to_string())
                {
                    "filtered"
                } else {
                    "closed"
                };
                results.push(json!({"port": port, "state": state}));
            }
            Err(failure) if results.is_empty() => return Err(failure),
            Err(failure) => {
                stopped = Some(failure.message().to_string());
                break;
            }
        }
    }
    Ok(Outcome::ok(
        json!({"host": args.host, "ports": results, "stopped": stopped}),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_bounds_port_lists() {
        assert_eq!(
            parse_ports("80, 22,8000-8002,80"),
            Ok(vec![22, 80, 8000, 8001, 8002])
        );
        for bad in ["", "0", "70000", "9-1", "a", "1-65535", "1-1000,2000-2100"] {
            assert!(parse_ports(bad).is_err(), "{bad}");
        }
        assert_eq!(parse_ports("1-1024").unwrap().len(), MAX_PORTS);
    }
}
