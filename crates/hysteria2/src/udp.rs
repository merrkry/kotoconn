use crate::wire::{self, Fragment, Reassembly};
use anyhow::{Result, ensure};
use kotoconn_protocol::{
    CloseScope, Datagram, Packet, Scope, ServerContext, packet_pair, pool::Pool, queue,
    table::ExpiringTable,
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
    generation: u64,
}

struct Reply {
    session: u32,
    generation: u64,
    packet: Packet,
}

struct Completion {
    session: u32,
    generation: u64,
    sender: mpsc::UnboundedSender<(u32, u64)>,
}

impl Drop for Completion {
    fn drop(&mut self) {
        let _ = self.sender.send((self.session, self.generation));
    }
}

pub fn send(
    connection: &quinn::Connection,
    session: u32,
    counter: &mut u16,
    packet: &Packet,
    pool: &Pool,
) -> Result<()> {
    let mtu = connection
        .max_datagram_size()
        .ok_or_else(|| anyhow::anyhow!("peer disabled QUIC datagrams"))?;
    let mut emitted = false;
    let mut send_error = None;
    let encoded = wire::for_each_fragment(session, *counter, packet, mtu, pool, |bytes| {
        emitted = true;
        if send_error.is_some() {
            return;
        }
        match connection.send_datagram(bytes) {
            Ok(()) | Err(quinn::SendDatagramError::TooLarge) => {}
            Err(error) => send_error = Some(error),
        }
    });
    if encoded.is_err() {
        // The protocol permits discarding a datagram that cannot be represented.
        return Ok(());
    }
    if emitted {
        *counter = counter.wrapping_add(1);
    }
    if let Some(error) = send_error {
        return Err(error.into());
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
                    let mut batch = Vec::with_capacity(32);
                    let pool = Pool::shared();
                    loop {
                        let count = driver.rx.recv_many(&mut batch, 32).await;
                        if count == 0 {
                            return Ok(());
                        }
                        for packet in batch.drain(..) {
                            send(&connection, id, &mut counter, &packet, &pool)?;
                        }
                    }
                }) {
                    // A caller can close after the admission check. Its failed
                    // registration must not end the shared QUIC connection.
                    let _ = registration.reply.send(Err(error));
                    continue;
                }

                associations.insert(id, Association {
                    tx,
                    close: scope.close_on_drop(),
                    generation: 0,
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
    generation: u64,
    source: std::net::SocketAddr,
    responses: queue::Sender<Reply>,
    completed: mpsc::UnboundedSender<(u32, u64)>,
) -> Result<Association> {
    let scope = context.scope.child();
    let (user, mut driver) = packet_pair(scope.clone());
    let tx = driver.tx.clone();
    let handler = context.handler.clone();
    let completion = Completion {
        session: id,
        generation,
        sender: completed,
    };
    scope.spawn(async move {
        let _completion = completion;
        let work = handler.udp(source, user);
        tokio::pin!(work);

        let mut batch = Vec::with_capacity(32);
        loop {
            tokio::select! {
                result = &mut work => {
                    while let Ok(packet) = driver.rx.try_recv() {
                        let _ = responses.try_send(Reply {
                            session: id,
                            generation,
                            packet,
                        });
                    }
                    return result;
                }
                count = driver.rx.recv_many(&mut batch, 32) => {
                    if count == 0 {
                        return Ok(());
                    }
                    for packet in batch.drain(..) {
                        let _ = responses.try_send(Reply {
                            session: id,
                            generation,
                            packet,
                        });
                    }
                }
            }
        }
    })?;

    Ok(Association {
        tx,
        close: scope.close_on_drop(),
        generation,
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
    let (completed, mut completions) = mpsc::unbounded_channel();
    let mut generation = 0u64;
    let mut reassembly = Reassembly::default();
    let mut counter = 0;
    let mut reply_batch = Vec::with_capacity(32);
    let pool = Pool::shared();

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
            biased;
            // Hysteria2 UDP datagrams have no wire close frame; waiting for
            // udp_idle_timeout would stall graceful shutdown past the daemon deadline.
            _ = context.stopping.cancelled() => return Ok(()),
            _ = context.scope.cancelled() => return Ok(()),
            count = replies.recv_many(&mut reply_batch, 32) => {
                if count == 0 {
                    return Ok(());
                }
                for reply in reply_batch.drain(..) {
                    // A queued response from an expired association must not be sent
                    // through a later association reusing the same wire session ID.
                    if associations
                        .get(&reply.session)
                        .is_some_and(|entry| entry.generation == reply.generation)
                    {
                        send(&connection, reply.session, &mut counter, &reply.packet, &pool)?;
                        associations.touch(&reply.session, Instant::now());
                    }
                }
            }
            Some((session, done_gen)) = completions.recv() => {
                if associations
                    .get(&session)
                    .is_some_and(|entry| entry.generation == done_gen)
                {
                    associations.remove(&session);
                }
            }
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
                    generation = generation
                        .checked_add(1)
                        .ok_or_else(|| anyhow::anyhow!("Hysteria UDP generation exhausted"))?;
                    let Ok(association) = associate(
                        &context,
                        id,
                        generation,
                        connection.remote_address(),
                        responses.clone(),
                        completed.clone(),
                    ) else {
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
