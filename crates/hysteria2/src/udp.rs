use crate::wire::{self, Fragment, Reassembly};
use anyhow::{Result, ensure};
use kotoconn_protocol::{
    CloseScope, Datagram, Packet, Scope, ServerContext, packet_pair, queue, table::ExpiringTable,
};
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::{mpsc, oneshot},
    time::Instant,
};

const MAX_SERVER_ASSOCIATIONS: usize = 4096;

pub struct Registration {
    pub scope: Scope,
    pub owner: Box<dyn Send + Sync>,
    pub reply: oneshot::Sender<Result<Datagram>>,
}

struct Association {
    tx: queue::Sender<Packet>,
    close: CloseScope,
}

struct Reply {
    session: u32,
    association: Scope,
    packet: Packet,
}

pub fn send(
    connection: &quinn::Connection,
    session: u32,
    counter: &mut u16,
    packet: &Packet,
) -> Result<()> {
    let mtu = connection
        .max_datagram_size()
        .ok_or_else(|| anyhow::anyhow!("peer disabled QUIC datagrams"))?;
    let fragments = match wire::fragments(session, *counter, packet, mtu) {
        Ok(fragments) => fragments,
        // The protocol permits discarding a datagram that cannot be represented.
        Err(_) => return Ok(()),
    };

    *counter = counter.wrapping_add(1);
    for bytes in fragments {
        match connection.send_datagram(bytes) {
            Ok(()) | Err(quinn::SendDatagramError::TooLarge) => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

pub async fn client(
    connection: quinn::Connection,
    mut registrations: mpsc::Receiver<Registration>,
) -> Result<()> {
    let mut associations = HashMap::<u32, Association>::new();
    let mut next = 0u64;
    let mut reassembly = Reassembly::default();

    loop {
        tokio::select! {
            registration = registrations.recv() => {
                let Some(registration) = registration else {
                    return Ok(());
                };
                associations.retain(|_, value| !value.close.is_closed());
                if next > u32::MAX as u64 {
                    let _ = registration.reply.send(Err(anyhow::anyhow!("Hysteria UDP session ID space exhausted")));
                    continue;
                }
                if registration.reply.is_closed() || registration.scope.is_closed() {
                    continue;
                }

                let id = next as u32;
                next += 1;
                let scope = registration.scope;
                let owner = registration.owner;
                let (user, mut driver) = packet_pair(scope.clone());
                let tx = driver.tx.clone();
                let connection = connection.clone();
                if let Err(error) = scope.spawn(async move {
                    let _owner = owner;
                    let mut counter = 0;
                    while let Some(packet) = driver.rx.recv().await {
                        send(&connection, id, &mut counter, &packet)?;
                    }
                    Ok(())
                }) {
                    // A caller can close after the admission check. Its failed
                    // registration must not end the shared QUIC connection.
                    let _ = registration.reply.send(Err(error));
                    continue;
                }

                associations.insert(id, Association {
                    tx,
                    close: scope.close_on_drop(),
                });
                let _ = registration.reply.send(Ok(user));
            }
            received = connection.read_datagram() => {
                let bytes = received?;
                let Ok(part) = Fragment::decode(bytes) else {
                    continue;
                };
                if let Some(association) = associations.get(&part.session) {
                    if association.close.is_closed() {
                        associations.remove(&part.session);
                        continue;
                    }
                } else {
                    continue;
                }
                let Ok(Some((session, packet))) = reassembly.receive(part) else {
                    continue;
                };

                if let Some(association) = associations.get(&session) {
                    let _ = association.tx.try_send(packet);
                }
            }
        }
    }
}

fn associate(
    context: &ServerContext,
    id: u32,
    source: std::net::SocketAddr,
    responses: queue::Sender<Reply>,
) -> Result<Association> {
    let scope = context.scope.child();
    let (user, mut driver) = packet_pair(scope.clone());
    let tx = driver.tx.clone();
    let handler = context.handler.clone();
    let association = scope.clone();
    scope.spawn(async move {
        let work = handler.udp(source, user);
        tokio::pin!(work);

        loop {
            tokio::select! {
                result = &mut work => return result,
                packet = driver.rx.recv() => {
                    let Some(packet) = packet else {
                        return Ok(());
                    };
                    let _ = responses.try_send(Reply {
                        session: id,
                        association: association.clone(),
                        packet,
                    });
                }
            }
        }
    })?;

    Ok(Association {
        tx,
        close: scope.close_on_drop(),
    })
}

pub async fn server(
    connection: quinn::Connection,
    context: ServerContext,
    authenticated: Arc<AtomicBool>,
) -> Result<()> {
    let mut associations = ExpiringTable::<u32, Association>::default();
    let (responses, mut replies) = queue::channel(queue::INITIAL_BYTES, |reply: &Reply| {
        reply.packet.payload.len()
    });
    let mut reassembly = Reassembly::default();
    let mut counter = 0;

    // This expires network associations. Destination-specific policy sessions
    // retain their own idle clocks in the daemon.
    let retention = context.udp_idle_timeout.max(Duration::from_secs(1));
    loop {
        let expiry = associations.next_expiry(retention);
        let expire = async {
            match expiry {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending().await,
            }
        };

        tokio::select! {
            _ = context.stopping.cancelled() => return Ok(()),
            _ = expire => {
                associations.expire(retention, Instant::now());
            }
            received = connection.read_datagram() => {
                let bytes = received?;
                if !authenticated.load(Ordering::Acquire) {
                    continue;
                }
                let Ok(part) = Fragment::decode(bytes) else {
                    continue;
                };
                let Ok(Some((id, packet))) = reassembly.receive(part) else {
                    continue;
                };
                let now = Instant::now();

                if associations.get(&id).is_some_and(|value| value.close.is_closed()) {
                    associations.remove(&id);
                }
                if !associations.contains_key(&id) {
                    if associations.len() >= MAX_SERVER_ASSOCIATIONS {
                        associations.expire(retention, now);
                        if associations.len() >= MAX_SERVER_ASSOCIATIONS {
                            continue;
                        }
                    }
                    let Ok(association) =
                        associate(&context, id, connection.remote_address(), responses.clone())
                    else {
                        return Ok(());
                    };
                    associations.insert(id, association, now);
                }

                // SAFETY: The single owner inserted or found this ID immediately above.
                let association = associations.get(&id).expect("UDP association");
                if association.tx.try_send(packet).is_ok() {
                    associations.touch(&id, now);
                }
            }
            reply = replies.recv() => {
                let Some(reply) = reply else {
                    return Ok(());
                };
                // A queued response from an expired association must not be sent
                // through a later association reusing the same wire session ID.
                if reply.association.is_closed() {
                    continue;
                }

                if associations.contains_key(&reply.session) {
                    send(&connection, reply.session, &mut counter, &reply.packet)?;
                    associations.touch(&reply.session, Instant::now());
                }
            }
        }
    }
}

pub async fn register(
    registrations: &mpsc::Sender<Registration>,
    scope: Scope,
    owner: Box<dyn Send + Sync>,
) -> Result<Datagram> {
    ensure!(!scope.is_closed(), "UDP client closed");
    let (reply, receive) = oneshot::channel();
    registrations
        .send(Registration {
            scope,
            owner,
            reply,
        })
        .await?;
    receive.await?
}
