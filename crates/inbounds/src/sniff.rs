//! Inspect application payload before routing, then replay it unchanged.
mod quic;
mod tls;

use bytes::BytesMut;
use kotoconn_config::{SniffConfig, SniffProtocol, SniffResult};
use kotoconn_protocol::{BoxStream, Packet, Scope, prefix, queue};
use std::io;
use tokio::io::AsyncReadExt;

const MAX_BYTES: usize = 64 * 1024;
const MAX_PACKETS: usize = 32;

enum Outcome {
    NeedMore,
    Unknown,
    Found(SniffResult),
}

/// I/O errors remain session errors. Unrecognized, incomplete or oversized
/// payloads, timeout and interruption leave the flow without sniff metadata.
/// Dropping this future terminates inspection without returning or replaying data.
pub async fn tcp(
    mut stream: BoxStream,
    config: &SniffConfig,
    interruption: &Scope,
) -> io::Result<(BoxStream, Option<SniffResult>)> {
    let try_tls = config.enables(SniffProtocol::Tls);
    let try_http = config.enables(SniffProtocol::Http);
    if !try_tls && !try_http {
        return Ok((stream, None));
    }
    let mut bytes = BytesMut::with_capacity(4096);
    let mut acceptor = None;
    let mut fed = 0;

    let inspecting = async {
        loop {
            if !bytes.is_empty() {
                let outcome = if bytes[0] == 22 {
                    if try_tls {
                        let acceptor =
                            acceptor.get_or_insert_with(rustls::server::Acceptor::default);
                        tls::records(acceptor, &bytes[fed..])
                    } else {
                        Outcome::Unknown
                    }
                } else if try_http {
                    http(&bytes)
                } else {
                    Outcome::Unknown
                };
                fed = bytes.len();

                match outcome {
                    Outcome::Found(result) => return Ok::<_, io::Error>(Some(result)),
                    Outcome::Unknown => return Ok(None),
                    Outcome::NeedMore => {}
                }
                if bytes.len() == MAX_BYTES {
                    return Ok(None);
                }
            }

            let remaining = MAX_BYTES - bytes.len();
            if bytes.capacity() == bytes.len() {
                bytes.reserve(remaining.min(4096));
            }
            let count = (&mut stream)
                .take(remaining as u64)
                .read_buf(&mut bytes)
                .await?;
            if count == 0 {
                return Ok(None);
            }
        }
    };

    let result = tokio::select! {
        biased;
        _ = interruption.cancelled() => Ok(None),
        _ = tokio::time::sleep(config.timeout) => Ok(None),
        result = inspecting => result,
    };

    Ok((prefix(bytes.freeze(), stream), result?))
}

/// Each destination-specific UDP session is inspected once. Buffered datagrams
/// retain their addresses and order, including when a TUN worker takes over.
pub async fn udp(
    incoming: &mut queue::Receiver<Packet>,
    config: &SniffConfig,
    interruption: &Scope,
) -> Option<SniffResult> {
    if !config.enables(SniffProtocol::Quic) {
        return None;
    }
    let mut packets = Vec::new();
    let mut bytes = 0;
    let mut quic = quic::Inspector::default();

    let inspecting = async {
        while packets.len() < MAX_PACKETS && bytes < MAX_BYTES {
            let packet = incoming.recv().await?;
            bytes += packet.payload.len();
            let outcome = if bytes <= MAX_BYTES {
                quic.inspect(&packet.payload)
            } else {
                Outcome::Unknown
            };
            packets.push(packet);

            match outcome {
                Outcome::Found(result) => return Some(result),
                Outcome::Unknown => return None,
                Outcome::NeedMore => {}
            }
        }
        None
    };

    let result = tokio::select! {
        biased;
        _ = interruption.cancelled() => None,
        _ = tokio::time::sleep(config.timeout) => None,
        result = inspecting => result,
    };
    incoming.prepend(packets);
    result
}

fn http(bytes: &[u8]) -> Outcome {
    fn parse_with<const N: usize>(bytes: &[u8]) -> Result<Outcome, httparse::Error> {
        let mut headers = [httparse::EMPTY_HEADER; N];
        let mut request = httparse::Request::new(&mut headers);
        match request.parse(bytes)? {
            httparse::Status::Partial => Ok(Outcome::NeedMore),
            httparse::Status::Complete(_) => {
                // RFC 9112 sections 3.2.2-3.2.3: authority-form (CONNECT) and
                // absolute-form targets identify the destination; origin-form
                // and asterisk-form requests use Host.
                let domain = match (request.method, request.path.map(str::trim)) {
                    (Some("CONNECT"), Some(path)) => domain_from_authority(path),
                    (_, Some(path)) if !path.starts_with('/') && path != "*" => {
                        path.parse::<::http::Uri>().ok().and_then(|uri| {
                            uri.authority()
                                .and_then(|authority| domain_from_authority(authority.as_str()))
                        })
                    }
                    _ => request
                        .headers
                        .iter()
                        .find(|header| header.name.eq_ignore_ascii_case("host"))
                        .and_then(|header| std::str::from_utf8(header.value).ok())
                        .and_then(|value| domain_from_authority(value.trim())),
                };

                Ok(Outcome::Found(SniffResult {
                    protocol: SniffProtocol::Http,
                    domain,
                }))
            }
        }
    }

    match parse_with::<64>(bytes) {
        Ok(outcome) => outcome,
        Err(httparse::Error::TooManyHeaders) => {
            parse_with::<256>(bytes).unwrap_or(Outcome::Unknown)
        }
        Err(_) => Outcome::Unknown,
    }
}

fn domain_from_authority(raw: &str) -> Option<String> {
    if let Ok(endpoint) = kotoconn_protocol::authority::parse(raw) {
        return match endpoint {
            kotoconn_protocol::Endpoint::Domain { name, .. } => Some(name.to_ascii_lowercase()),
            kotoconn_protocol::Endpoint::Ip { .. } => None,
        };
    }
    // Host headers and absolute-form URIs may omit the port.
    if raw.parse::<std::net::IpAddr>().is_err()
        && kotoconn_protocol::authority::is_valid_hostname(raw)
    {
        return Some(raw.to_ascii_lowercase());
    }
    None
}
