use crate::{padding::PaddingScheme, session::Session, tls, udp, wire};
use anyhow::Result;
use futures_util::future::BoxFuture;
use kotoconn_config::AnyTlsInboundConfig;
use kotoconn_protocol::{self as p, socks5_addr, *};
use std::net::SocketAddr;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

pub struct Server {
    acceptor: TlsAcceptor,
    password: [u8; 32],
    padding: PaddingScheme,
}

impl Server {
    pub fn new(options: &AnyTlsInboundConfig) -> Result<Self> {
        Ok(Self {
            acceptor: tls::server(&options.tls)?,
            password: wire::password_hash(&options.password),
            padding: match &options.padding_scheme {
                Some(raw) => PaddingScheme::parse(raw.as_bytes())?,
                None => PaddingScheme::default(),
            },
        })
    }
}

impl p::Server for Server {
    fn bind(
        &self,
        address: SocketAddr,
        context: ServerContext,
    ) -> BoxFuture<'_, Result<BoundServer>> {
        let acceptor = self.acceptor.clone();
        let password = self.password;
        let padding = self.padding.clone();
        Box::pin(async move {
            let listener = TcpListener::bind(address).await?;
            let local_addr = listener.local_addr()?;
            let connection_context = context.clone();
            Ok(BoundServer {
                local_addr,
                run: Box::pin(accept_loop(
                    listener,
                    context,
                    move |stream, peer, _, scope| {
                        let acceptor = acceptor.clone();
                        let padding = padding.clone();
                        let context = connection_context.clone();
                        async move {
                            let Some(tls) = accept_handshake_with(
                                &context.stopping,
                                context.handshake_timeout,
                                async {
                                    let mut tls = acceptor.accept(stream).await?;
                                    wire::authenticate(&mut tls, &password).await?;
                                    Ok(tls)
                                },
                            )
                            .await?
                            else {
                                return Ok(());
                            };
                            let streams = scope.clone();
                            let stopping = context.stopping.clone();
                            let handshake_timeout = context.handshake_timeout;
                            let closed = Session::server(
                                tls,
                                &scope,
                                padding,
                                Box::new(move |mut stream| {
                                    if context.stopping.is_cancelled() {
                                        return Ok(());
                                    }
                                    let scope = streams.child();
                                    let handler = context.handler.clone();
                                    let stopping = context.stopping.clone();
                                    let work_scope = scope.clone();
                                    scope.spawn(async move {
                                        let Some(destination) = accept_handshake_with(
                                            &stopping,
                                            handshake_timeout,
                                            socks5_addr::read(&mut stream),
                                        )
                                        .await?
                                        else {
                                            return Ok(());
                                        };
                                        if udp::is_sentinel(&destination) {
                                            let Some(destination) = accept_handshake_with(
                                                &stopping,
                                                handshake_timeout,
                                                udp::read_request(&mut stream),
                                            )
                                            .await?
                                            else {
                                                return Ok(());
                                            };
                                            let association =
                                                udp::start(stream, destination, work_scope)?;
                                            handler.udp(peer, association).await
                                        } else {
                                            handler.tcp(peer, destination, stream, work_scope).await
                                        }
                                    })
                                }),
                                stopping,
                                handshake_timeout,
                            )?;
                            // Streams closed by the peer's FIN still deliver
                            // their queued bytes; open streams fail when the
                            // session ends.
                            closed.cancelled().await;
                            Ok(())
                        }
                    },
                )),
            })
        })
    }
}
