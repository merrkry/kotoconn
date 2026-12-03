use anyhow::{Context, Result, ensure};
use futures_util::future::BoxFuture;
use hickory_server::{
    proto::op::{DnsRequest, Edns, Header, Message, MessageType, OpCode, ResponseCode},
    proto::rr::RecordType,
    proto::serialize::binary::{BinDecodable, BinDecoder, BinEncodable, BinEncoder},
};
use kotoconn_config::{
    DnsHandlerResult, DnsListenerConfig, DnsRequestInfo, InboundId, TransportProtocol,
};
use kotoconn_protocol::Scope;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    sync::Semaphore,
};
use tokio_util::sync::CancellationToken;

/// A TCP client that sends no complete message for this long is disconnected.
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_UDP_CONCURRENCY: usize = 1024;
const MAX_TCP_CONCURRENCY: usize = 512;

pub trait Handler: Send + Sync + 'static {
    fn handle(
        &self,
        request: DnsRequest,
        info: DnsRequestInfo,
    ) -> BoxFuture<'_, Result<DnsHandlerResult>>;
}

pub struct BoundListener {
    pub address: SocketAddr,
    pub run: BoxFuture<'static, Result<()>>,
}

/// Requests run in `scope`. Once `stopping` is cancelled, the listener reads no
/// new request; requests already read are still answered.
pub async fn bind(
    id: InboundId,
    config: &DnsListenerConfig,
    handler: Arc<dyn Handler>,
    stopping: CancellationToken,
    scope: Scope,
) -> Result<BoundListener> {
    ensure!(
        !config.protocols.is_empty(),
        "DNS listener requires at least one protocol"
    );
    ensure!(
        config.protocols.len() <= 2
            && (config.protocols.len() != 2 || config.protocols[0] != config.protocols[1]),
        "duplicate DNS listener protocol"
    );

    let (address, tcp, udp) = bind_sockets(config).await?;
    let responder = Arc::new(Responder::new(id, handler));
    let run = Box::pin(async move {
        let udp = async {
            match udp {
                Some(socket) => serve_udp(Arc::new(socket), &responder, &stopping, &scope).await,
                None => Ok(()),
            }
        };
        let tcp = async {
            match tcp {
                Some(listener) => serve_tcp(listener, &responder, &stopping, &scope).await,
                None => Ok(()),
            }
        };

        tokio::try_join!(udp, tcp)?;
        Ok(())
    });
    Ok(BoundListener { address, run })
}

async fn serve_udp(
    socket: Arc<UdpSocket>,
    responder: &Arc<Responder>,
    stopping: &CancellationToken,
    scope: &Scope,
) -> Result<()> {
    let mut buffer = vec![0; usize::from(u16::MAX)];
    let concurrency = Arc::new(Semaphore::new(MAX_UDP_CONCURRENCY));

    loop {
        let received = tokio::select! {
            biased;
            _ = stopping.cancelled() => return Ok(()),
            received = socket.recv_from(&mut buffer) => received,
        };
        let (length, source) = match received {
            Ok(received) => received,
            // Some platforms report ICMP errors of earlier replies on the next receive.
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionRefused
                ) =>
            {
                tracing::debug!(%error, "DNS UDP receive failed");
                continue;
            }
            Err(error) => return Err(error).context("DNS UDP listener"),
        };
        // A reply to port zero cannot be delivered.
        if source.port() == 0 {
            continue;
        }
        let Ok(permit) = concurrency.clone().try_acquire_owned() else {
            continue;
        };

        let request = buffer[..length].to_vec();
        let (responder, socket) = (responder.clone(), socket.clone());
        if scope
            .spawn(async move {
                let _permit = permit;
                let Some(response) = responder
                    .respond(request, source, TransportProtocol::Udp)
                    .await
                else {
                    return Ok(());
                };
                if let Err(error) = socket.send_to(&response, source).await {
                    tracing::debug!(%source, %error, "DNS client response failed");
                }
                Ok(())
            })
            .is_err()
        {
            return Ok(());
        }
    }
}

async fn serve_tcp(
    listener: TcpListener,
    responder: &Arc<Responder>,
    stopping: &CancellationToken,
    scope: &Scope,
) -> Result<()> {
    let concurrency = Arc::new(Semaphore::new(MAX_TCP_CONCURRENCY));
    loop {
        let permit = tokio::select! {
            biased;
            _ = stopping.cancelled() => break,
            permit = concurrency.clone().acquire_owned() => match permit {
                Ok(permit) => permit,
                Err(_) => break,
            },
        };
        let Some((stream, source)) =
            kotoconn_protocol::accept(&listener, stopping.cancelled()).await
        else {
            break;
        };
        let _ = stream.set_nodelay(true);
        let (responder, stopping) = (responder.clone(), stopping.clone());
        if scope
            .spawn(async move {
                let _permit = permit;
                if let Err(error) = serve_stream(stream, source, &responder, &stopping).await {
                    tracing::debug!(%source, error = %format_args!("{error:#}"), "DNS TCP connection failed");
                }
                Ok(())
            })
            .is_err()
        {
            return Ok(());
        }
    }
    Ok(())
}

/// Answers the DNS messages of one TCP connection, one at a time, so one client
/// cannot run unbounded policy calls. Once `stopping` is cancelled, it reads no
/// new message. The connection ends with an orderly close of the write side.
pub async fn serve_stream(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    source: SocketAddr,
    responder: &Responder,
    stopping: &CancellationToken,
) -> Result<()> {
    loop {
        let read = async {
            let length = stream.read_u16().await?;
            let mut message = vec![0; usize::from(length)];
            stream.read_exact(&mut message).await?;
            Ok::<_, std::io::Error>(message)
        };
        let message = tokio::select! {
            biased;
            _ = stopping.cancelled() => break,
            message = tokio::time::timeout(TCP_IDLE_TIMEOUT, read) => match message {
                Ok(Ok(message)) => message,
                Ok(Err(error)) if error.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Ok(Err(error)) => return Err(error.into()),
                Err(_) => break,
            },
        };

        if let Some(response) = responder
            .respond(message, source, TransportProtocol::Tcp)
            .await
        {
            let length = u16::try_from(response.len()).context("DNS response too long")?;
            let mut framed = Vec::with_capacity(2 + response.len());
            framed.extend_from_slice(&length.to_be_bytes());
            framed.extend_from_slice(&response);
            stream.write_all(&framed).await?;
            // Buffering streams would hold the answer while the client waits for it.
            stream.flush().await?;
        }
    }

    stream.shutdown().await?;
    Ok(())
}

async fn bind_sockets(
    config: &DnsListenerConfig,
) -> Result<(SocketAddr, Option<TcpListener>, Option<UdpSocket>)> {
    for attempt in 0..8 {
        let mut address = config.listen;
        let tcp = if config.protocols.contains(&TransportProtocol::Tcp) {
            let listener = TcpListener::bind(address)
                .await
                .with_context(|| format!("DNS TCP listener {address}"))?;
            address = listener.local_addr()?;
            Some(listener)
        } else {
            None
        };
        let udp = if config.protocols.contains(&TransportProtocol::Udp) {
            match UdpSocket::bind(address).await {
                Ok(socket) => {
                    address = socket.local_addr()?;
                    Some(socket)
                }
                // TCP port-zero allocation cannot see UDP reservations. A new
                // allocation may resolve that collision; explicit ports fail.
                Err(error)
                    if error.kind() == std::io::ErrorKind::AddrInUse
                        && config.listen.port() == 0
                        && tcp.is_some()
                        && attempt < 7 =>
                {
                    continue;
                }
                Err(error) => {
                    return Err(error).with_context(|| format!("DNS UDP listener {address}"));
                }
            }
        } else {
            None
        };
        return Ok((address, tcp, udp));
    }
    // SAFETY: every iteration returns except retryable collisions, and the last
    // iteration does not allow a retry.
    unreachable!("final bind attempt returns its result")
}

/// Answers DNS messages that `inbound` received with a policy handler.
pub struct Responder {
    inbound: InboundId,
    handler: Arc<dyn Handler>,
}

impl Responder {
    pub fn new(inbound: InboundId, handler: Arc<dyn Handler>) -> Self {
        Self { inbound, handler }
    }

    /// The encoded response to one received message, if it gets any.
    pub async fn respond(
        &self,
        bytes: Vec<u8>,
        source: SocketAddr,
        protocol: TransportProtocol,
    ) -> Option<Vec<u8>> {
        // A message without a complete header is not a DNS query and gets no response.
        let header = Header::read(&mut BinDecoder::new(&bytes)).ok()?;
        // Answering a response could start a loop between two listeners.
        if header.metadata.message_type != MessageType::Query {
            return None;
        }
        let message = match Message::from_vec(&bytes) {
            Ok(message) => message,
            Err(_) => {
                let metadata = header.metadata;
                return Message::error_msg(metadata.id, metadata.op_code, ResponseCode::FormErr)
                    .to_vec()
                    .ok();
            }
        };
        // RFC 6891 section 6.2.3: values lower than 512 MUST be treated as 512.
        let client_edns_max = message
            .edns
            .as_ref()
            .map(|edns| edns.max_payload().max(512));
        let limit = match protocol {
            TransportProtocol::Udp => client_edns_max.unwrap_or(512),
            TransportProtocol::Tcp => u16::MAX,
        };

        let request_metadata = message.metadata;
        let request_queries = message.queries.clone();
        let request_edns = message.edns.clone();
        let id = request_metadata.id;

        // RFC 6891 section 6.1.3: respond with BADVERS for unsupported EDNS versions.
        let error_code = if request_edns
            .as_ref()
            .is_some_and(|edns| edns.version() != 0)
        {
            Some(ResponseCode::BADVERS)
        } else if request_metadata.op_code != OpCode::Query || message.signature.is_some() {
            Some(ResponseCode::NotImp)
        } else if request_queries.len() != 1 {
            Some(ResponseCode::FormErr)
        } else if matches!(
            request_queries[0].query_type,
            RecordType::AXFR | RecordType::IXFR
        ) {
            Some(ResponseCode::NotImp)
        } else {
            None
        };
        let result = if let Some(code) = error_code {
            Err(code)
        } else {
            let info = DnsRequestInfo {
                inbound: self.inbound,
                source,
                protocol,
            };
            match self.handler.handle(DnsRequest::from(message), info).await {
                Ok(DnsHandlerResult::Drop) => return None,
                Ok(DnsHandlerResult::Response(response)) => Ok(response),
                Err(error) => {
                    tracing::warn!(inbound_id = self.inbound.0.get(), %source, error = %format_args!("{error:#}"), "DNS policy failed");
                    Err(ResponseCode::ServFail)
                }
            }
        };

        match result {
            Ok(response) => {
                let mut message = response.into_message();
                message.metadata.id = id;
                message.metadata.message_type = MessageType::Response;
                message.queries = request_queries;
                // RFC 6891 section 7: include OPT if and only if the client sent EDNS,
                // normalized to version 0 and capped to the client's UDP payload limit.
                if let (Some(req_edns), Some(maximum)) = (&request_edns, client_edns_max) {
                    if let Some(edns) = &mut message.edns {
                        edns.set_version(0);
                        edns.set_max_payload(edns.max_payload().max(512).min(maximum));
                        if !req_edns.flags().dnssec_ok {
                            edns.set_dnssec_ok(false);
                        }
                    } else {
                        message.edns = Some(response_edns(maximum));
                    }
                } else {
                    message.edns = None;
                }
                encode(&message, id, limit)
            }
            Err(code) => {
                let mut error = Message::error_msg(id, request_metadata.op_code, code);
                error.metadata.recursion_desired = request_metadata.recursion_desired;
                error.metadata.checking_disabled = request_metadata.checking_disabled;
                error.queries = request_queries;
                error.edns = client_edns_max.map(response_edns);
                encode(&error, id, limit)
            }
        }
    }
}

fn response_edns(max_payload: u16) -> Edns {
    let mut edns = Edns::new();
    edns.set_version(0);
    edns.set_max_payload(max_payload.max(512));
    edns
}

/// Emitting truncates a response that exceeds `limit`; a response that still
/// cannot be encoded becomes SERVFAIL. Truncated EDNS replies retain OPT per
/// RFC 6891 section 7.
fn encode(message: &Message, id: u16, limit: u16) -> Option<Vec<u8>> {
    let mut bytes = Vec::with_capacity(512);
    let mut encoder = BinEncoder::new(&mut bytes);
    encoder.set_max_size(limit);

    match message.emit(&mut encoder) {
        Ok(()) => {
            // Hickory emits OPT after the answer/authority/additional sections,
            // so truncation can drop OPT when those records fill `limit`.
            if let Some(edns) = &message.edns
                && bytes.get(2).is_some_and(|flags| flags & 0x02 != 0)
                && Message::from_vec(&bytes)
                    .ok()
                    .and_then(|m| m.edns)
                    .is_none()
            {
                let mut minimal = Message::response(id, message.metadata.op_code);
                minimal.metadata = message.metadata;
                minimal.metadata.truncation = true;
                minimal.queries = message.queries.clone();
                minimal.edns = Some(response_edns(edns.max_payload()));
                let mut retry = Vec::with_capacity(512);
                let mut retry_encoder = BinEncoder::new(&mut retry);
                retry_encoder.set_max_size(limit);
                if minimal.emit(&mut retry_encoder).is_ok() {
                    return Some(retry);
                }
            }
            Some(bytes)
        }
        Err(error) => {
            tracing::error!(%error, "encoding a DNS response failed");
            Message::error_msg(id, OpCode::Query, ResponseCode::ServFail)
                .to_vec()
                .ok()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        pin::Pin,
        sync::atomic::{AtomicBool, Ordering},
        task::{Context, Poll},
    };

    /// Records whether the server closed its write side.
    struct Closing<S> {
        stream: S,
        shut_down: Arc<AtomicBool>,
    }

    impl<S: AsyncRead + Unpin> AsyncRead for Closing<S> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buffer: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.stream).poll_read(cx, buffer)
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for Closing<S> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.stream).poll_write(cx, bytes)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.stream).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            self.shut_down.store(true, Ordering::Release);
            Pin::new(&mut self.stream).poll_shutdown(cx)
        }
    }

    /// Delivers written bytes only when flushed, like a framed protocol stream.
    struct Buffering<S> {
        stream: S,
        pending: Vec<u8>,
    }

    impl<S: AsyncRead + Unpin> AsyncRead for Buffering<S> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buffer: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.stream).poll_read(cx, buffer)
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for Buffering<S> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.pending.extend_from_slice(bytes);
            Poll::Ready(Ok(bytes.len()))
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            let this = &mut *self;
            while !this.pending.is_empty() {
                let written =
                    std::task::ready!(Pin::new(&mut this.stream).poll_write(cx, &this.pending))?;
                this.pending.drain(..written);
            }
            Pin::new(&mut this.stream).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            std::task::ready!(self.as_mut().poll_flush(cx))?;
            Pin::new(&mut self.stream).poll_shutdown(cx)
        }
    }

    struct Echo;

    impl Handler for Echo {
        fn handle(
            &self,
            request: DnsRequest,
            _: DnsRequestInfo,
        ) -> BoxFuture<'_, Result<DnsHandlerResult>> {
            Box::pin(async move {
                let (mut message, _) = request.into_parts();
                message.metadata.message_type = MessageType::Response;
                Ok(DnsHandlerResult::Response(
                    hickory_server::proto::op::DnsResponse::from_message(message)?,
                ))
            })
        }
    }

    // The client waits for each answer before it sends the next query.
    #[tokio::test]
    async fn each_answer_is_delivered_before_the_next_query_is_read() {
        let (mut client, server) = tokio::io::duplex(1024);
        let responder = Responder::new(InboundId(std::num::NonZeroU64::MIN), Arc::new(Echo));
        let server = Buffering {
            stream: server,
            pending: Vec::new(),
        };
        let stopping = CancellationToken::new();
        let serving = serve_stream(
            server,
            "127.0.0.1:53".parse().unwrap(),
            &responder,
            &stopping,
        );
        tokio::pin!(serving);

        let mut query = Message::query();
        query.metadata.id = 7;
        query.queries.push(hickory_server::proto::op::Query::query(
            "example.".parse().unwrap(),
            RecordType::A,
        ));
        let query = query.to_vec().unwrap();
        let exchange = async {
            client
                .write_u16(u16::try_from(query.len()).unwrap())
                .await
                .unwrap();
            client.write_all(&query).await.unwrap();
            let length = client.read_u16().await.unwrap();
            let mut answer = vec![0; usize::from(length)];
            client.read_exact(&mut answer).await.unwrap();
            Message::from_vec(&answer).unwrap()
        };

        tokio::select! {
            result = &mut serving => panic!("server stopped early: {result:?}"),
            answer = exchange => assert_eq!(answer.metadata.id, 7),
        }
    }

    // Some streams, such as TUN connections, abort unless their writer closes them.
    #[tokio::test]
    async fn a_client_half_close_ends_the_stream_in_order() {
        let (mut client, server) = tokio::io::duplex(1024);
        let shut_down = Arc::new(AtomicBool::new(false));
        let responder = Responder::new(InboundId(std::num::NonZeroU64::MIN), Arc::new(Unused));
        client.shutdown().await.unwrap();

        serve_stream(
            Closing {
                stream: server,
                shut_down: shut_down.clone(),
            },
            "127.0.0.1:53".parse().unwrap(),
            &responder,
            &CancellationToken::new(),
        )
        .await
        .unwrap();
        assert!(shut_down.load(Ordering::Acquire));
    }

    struct Unused;

    impl Handler for Unused {
        fn handle(
            &self,
            _: DnsRequest,
            _: DnsRequestInfo,
        ) -> BoxFuture<'_, Result<DnsHandlerResult>> {
            panic!("response packets must never enter policy");
        }
    }

    #[tokio::test]
    async fn responses_get_no_reply() {
        let responder = Responder::new(InboundId(std::num::NonZeroU64::MIN), Arc::new(Unused));
        let response = vec![0x12, 0x34, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let reply = responder
            .respond(
                response,
                "127.0.0.1:53".parse().unwrap(),
                TransportProtocol::Udp,
            )
            .await;
        assert!(reply.is_none(), "listener replied to a response: {reply:?}");
    }

    struct WithEdns;

    impl Handler for WithEdns {
        fn handle(
            &self,
            request: DnsRequest,
            _: DnsRequestInfo,
        ) -> BoxFuture<'_, Result<DnsHandlerResult>> {
            Box::pin(async move {
                let (mut message, _) = request.into_parts();
                message.metadata.message_type = MessageType::Response;
                let mut edns = hickory_server::proto::op::Edns::new();
                edns.set_max_payload(4096);
                message.edns = Some(edns);
                Ok(DnsHandlerResult::Response(
                    hickory_server::proto::op::DnsResponse::from_message(message)?,
                ))
            })
        }
    }

    #[tokio::test]
    async fn edns_is_stripped_for_non_edns_clients_and_clamped_to_at_least_512() {
        let responder = Responder::new(InboundId(std::num::NonZeroU64::MIN), Arc::new(WithEdns));
        let mut plain = Message::query();
        plain.metadata.id = 11;
        plain.queries.push(hickory_server::proto::op::Query::query(
            "example.".parse().unwrap(),
            RecordType::A,
        ));
        let reply = responder
            .respond(
                plain.to_vec().unwrap(),
                "127.0.0.1:53".parse().unwrap(),
                TransportProtocol::Udp,
            )
            .await
            .unwrap();
        let parsed = Message::from_vec(&reply).unwrap();
        assert!(parsed.edns.is_none());

        let mut tiny_edns = plain.clone();
        let mut edns = hickory_server::proto::op::Edns::new();
        edns.set_max_payload(128);
        tiny_edns.edns = Some(edns);
        let reply = responder
            .respond(
                tiny_edns.to_vec().unwrap(),
                "127.0.0.1:53".parse().unwrap(),
                TransportProtocol::Udp,
            )
            .await
            .unwrap();
        let parsed = Message::from_vec(&reply).unwrap();
        assert_eq!(parsed.edns.unwrap().max_payload(), 512);

        // A plain policy answer to an EDNS query still emits a version-0 OPT record.
        struct PlainAnswer;
        impl Handler for PlainAnswer {
            fn handle(
                &self,
                request: DnsRequest,
                _: DnsRequestInfo,
            ) -> BoxFuture<'_, Result<DnsHandlerResult>> {
                Box::pin(async move {
                    let (mut message, _) = request.into_parts();
                    message.metadata.message_type = MessageType::Response;
                    message.edns = None;
                    Ok(DnsHandlerResult::Response(
                        hickory_server::proto::op::DnsResponse::from_message(message)?,
                    ))
                })
            }
        }
        let plain_responder =
            Responder::new(InboundId(std::num::NonZeroU64::MIN), Arc::new(PlainAnswer));
        let mut edns_query = plain.clone();
        let mut edns = Edns::new();
        edns.set_max_payload(1232);
        edns_query.edns = Some(edns);
        let reply = plain_responder
            .respond(
                edns_query.to_vec().unwrap(),
                "127.0.0.1:53".parse().unwrap(),
                TransportProtocol::Udp,
            )
            .await
            .unwrap();
        let parsed = Message::from_vec(&reply).unwrap();
        let out_edns = parsed.edns.unwrap();
        assert_eq!(out_edns.version(), 0);
        assert_eq!(out_edns.max_payload(), 1232);

        // EDNS version 1 must be rejected with BADVERS before invoking policy,
        // and local error responses must not copy client OPT options.
        let unused_responder =
            Responder::new(InboundId(std::num::NonZeroU64::MIN), Arc::new(Unused));
        let mut bad_ver = plain.clone();
        let mut v1 = Edns::new();
        v1.set_version(1);
        v1.set_max_payload(1232);
        v1.options_mut()
            .insert(hickory_server::proto::rr::rdata::opt::EdnsOption::Subnet(
                "192.0.2.0/24".parse().unwrap(),
            ));
        bad_ver.edns = Some(v1);
        let reply = unused_responder
            .respond(
                bad_ver.to_vec().unwrap(),
                "127.0.0.1:53".parse().unwrap(),
                TransportProtocol::Udp,
            )
            .await
            .unwrap();
        let parsed = Message::from_vec(&reply).unwrap();
        // RFC 6891 / RFC 2845 share extended RCODE 16 for BADVERS and BADSIG;
        // hickory decodes wire code 16 as BADSIG without TSIG context.
        assert_eq!(
            u16::from(parsed.metadata.response_code),
            u16::from(ResponseCode::BADVERS)
        );
        let out_edns = parsed.edns.unwrap();
        assert_eq!(out_edns.version(), 0);
        assert!(out_edns.options().as_ref().is_empty());
    }

    #[tokio::test]
    async fn truncated_edns_reply_retains_opt() {
        // With a 512-byte UDP limit, header (12) + question for "example." (13)
        // take 25 bytes. Two 226-byte TXT records take 2 * 239 = 478 bytes
        // (503 total), leaving 9 bytes, which is too small for the 11-byte OPT
        // record so Hickory's first pass drops OPT and the `encode` fallback runs.
        struct LargeAnswer;
        impl Handler for LargeAnswer {
            fn handle(
                &self,
                request: DnsRequest,
                _: DnsRequestInfo,
            ) -> BoxFuture<'_, Result<DnsHandlerResult>> {
                Box::pin(async move {
                    let (mut message, _) = request.into_parts();
                    message.metadata.message_type = MessageType::Response;
                    let qname = message.queries[0].name.clone();
                    for _ in 0..4 {
                        message
                            .answers
                            .push(hickory_server::proto::rr::Record::from_rdata(
                                qname.clone(),
                                60,
                                hickory_server::proto::rr::RData::TXT(
                                    hickory_server::proto::rr::rdata::TXT::new(vec![
                                        "x".repeat(226),
                                    ]),
                                ),
                            ));
                    }
                    Ok(DnsHandlerResult::Response(
                        hickory_server::proto::op::DnsResponse::from_message(message)?,
                    ))
                })
            }
        }
        let responder = Responder::new(InboundId(std::num::NonZeroU64::MIN), Arc::new(LargeAnswer));
        let mut query = Message::query();
        query.metadata.id = 19;
        query.queries.push(hickory_server::proto::op::Query::query(
            "example.".parse().unwrap(),
            RecordType::TXT,
        ));
        let mut edns = Edns::new();
        edns.set_max_payload(512);
        query.edns = Some(edns);
        let reply = responder
            .respond(
                query.to_vec().unwrap(),
                "127.0.0.1:53".parse().unwrap(),
                TransportProtocol::Udp,
            )
            .await
            .unwrap();
        assert!(reply.len() <= 512);
        let parsed = Message::from_vec(&reply).unwrap();
        assert!(parsed.metadata.truncation);
        let out_edns = parsed.edns.expect("truncated EDNS reply retains OPT");
        assert_eq!(out_edns.version(), 0);
        assert_eq!(out_edns.max_payload(), 512);
    }
}
