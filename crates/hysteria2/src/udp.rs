use crate::wire::{self, Fragment, Reassembly};
use anyhow::{Result, ensure};
use kotoconn_protocol::{
    Activity, CloseScope, Datagram, Packet, Scope, ServerContext, packet_pair, pool::Pool, queue,
    table::ExpiringTable,
};
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU16, Ordering},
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

struct ClientAssociation {
    tx: queue::Sender<Packet>,
    close: CloseScope,
}

struct ClientCompletion {
    id: u32,
    sender: mpsc::UnboundedSender<u32>,
}

impl Drop for ClientCompletion {
    fn drop(&mut self) {
        let _ = self.sender.send(self.id);
    }
}

struct ServerAssociation {
    tx: queue::Sender<Packet>,
    close: CloseScope,
    activity: Activity,
    generation: u64,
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
    counter: &AtomicU16,
    packet: &Packet,
    pool: &Pool,
) -> Result<()> {
    let mtu = connection
        .max_datagram_size()
        .ok_or_else(|| anyhow::anyhow!("peer disabled QUIC datagrams"))?;
    let packet_id = counter.fetch_add(1, Ordering::Relaxed);
    let mut send_error = None;
    let encoded = wire::for_each_fragment(session, packet_id, packet, mtu, pool, |bytes| {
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
    if let Some(error) = send_error {
        return Err(error.into());
    }
    Ok(())
}

pub async fn client(
    connection: quinn::Connection,
    mut registrations: mpsc::Receiver<Registration>,
) -> Result<()> {
    let mut associations = HashMap::<u32, ClientAssociation>::new();
    let (completed, mut completions) = mpsc::unbounded_channel();
    let mut next = 0u64;
    let mut reassembly = Reassembly::default();

    loop {
        tokio::select! {
            Some(done_id) = completions.recv() => {
                associations.remove(&done_id);
            }
            registration = registrations.recv() => {
                let Some(registration) = registration else {
                    return Ok(());
                };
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
                let completion = ClientCompletion {
                    id,
                    sender: completed.clone(),
                };
                if let Err(error) = scope.spawn(async move {
                    let _owner = owner;
                    let _completion = completion;
                    let counter = AtomicU16::new(0);
                    let mut batch = Vec::with_capacity(32);
                    let pool = Pool::shared();
                    loop {
                        let count = driver.rx.recv_many(&mut batch, 32).await;
                        if count == 0 {
                            return Ok(());
                        }
                        for packet in batch.drain(..) {
                            send(&connection, id, &counter, &packet, &pool)?;
                        }
                    }
                }) {
                    // A caller can close after the admission check. Its failed
                    // registration must not end the shared QUIC connection.
                    let _ = registration.reply.send(Err(error));
                    continue;
                }

                associations.insert(id, ClientAssociation {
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
    connection: quinn::Connection,
    id: u32,
    generation: u64,
    source: std::net::SocketAddr,
    counter: Arc<AtomicU16>,
    completed: mpsc::UnboundedSender<(u32, u64)>,
) -> Result<ServerAssociation> {
    let scope = context.scope.child();
    let activity = Activity::default();
    let (user, mut driver) = packet_pair(scope.clone());
    let tx = driver.tx.clone();
    let handler = context.handler.clone();
    let completion = Completion {
        session: id,
        generation,
        sender: completed,
    };
    let send_scope = scope.clone();
    let send_activity = activity.clone();
    scope.spawn(async move {
        let _completion = completion;
        let work = handler.udp(source, user);
        tokio::pin!(work);

        let pool = Pool::shared();
        let mut batch = Vec::with_capacity(32);
        loop {
            tokio::select! {
                result = &mut work => {
                    let mut sent_any = false;
                    while let Ok(packet) = driver.rx.try_recv() {
                        if send_scope.is_closed() {
                            break;
                        }
                        if send(&connection, id, &counter, &packet, &pool).is_err() {
                            break;
                        }
                        sent_any = true;
                    }
                    if sent_any {
                        send_activity.record();
                    }
                    return result;
                }
                count = driver.rx.recv_many(&mut batch, 32) => {
                    if count == 0 {
                        return work.await;
                    }
                    let mut sent_any = false;
                    for packet in batch.drain(..) {
                        if send_scope.is_closed() {
                            return Ok(());
                        }
                        send(&connection, id, &counter, &packet, &pool)?;
                        sent_any = true;
                    }
                    if sent_any {
                        send_activity.record();
                    }
                }
            }
        }
    })?;

    Ok(ServerAssociation {
        tx,
        close: scope.close_on_drop(),
        activity,
        generation,
    })
}

pub async fn server(
    connection: quinn::Connection,
    context: ServerContext,
    authenticated: Arc<AtomicBool>,
) -> Result<()> {
    let mut associations = ExpiringTable::<u32, ServerAssociation>::default();
    let (completed, mut completions) = mpsc::unbounded_channel();
    let mut generation = 0u64;
    let counter = Arc::new(AtomicU16::new(0));
    let mut reassembly = Reassembly::default();

    // This expires network associations. Destination-specific policy sessions
    // retain their own idle clocks in the daemon.
    let retention = context.udp_idle_timeout.max(Duration::from_secs(1));
    let expiry_sleep = tokio::time::sleep_until(Instant::now());
    tokio::pin!(expiry_sleep);
    let mut armed_expiry: Option<Instant> = None;

    loop {
        let expiry = associations.next_expiry(retention);
        if expiry != armed_expiry {
            armed_expiry = expiry;
            if let Some(at) = expiry {
                expiry_sleep.as_mut().reset(at);
            }
        }

        tokio::select! {
            biased;
            // Hysteria2 UDP datagrams have no wire close frame; waiting for
            // udp_idle_timeout would stall graceful shutdown past the daemon deadline.
            _ = context.stopping.cancelled() => return Ok(()),
            _ = context.scope.cancelled() => return Ok(()),
            Some((session, done_gen)) = completions.recv() => {
                if associations
                    .get(&session)
                    .is_some_and(|entry| entry.generation == done_gen)
                {
                    associations.remove(&session);
                }
            }
            () = &mut expiry_sleep, if armed_expiry.is_some() => {
                armed_expiry = None;
                associations.expire_with_activity(retention, Instant::now(), |entry| {
                    entry.activity.last()
                });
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
                        associations.expire_with_activity(retention, now, |entry| {
                            entry.activity.last()
                        });
                        if associations.len() >= MAX_SERVER_ASSOCIATIONS {
                            continue;
                        }
                    }
                    generation = generation
                        .checked_add(1)
                        .ok_or_else(|| anyhow::anyhow!("Hysteria UDP generation exhausted"))?;
                    let Ok(association) = associate(
                        &context,
                        connection.clone(),
                        id,
                        generation,
                        connection.remote_address(),
                        counter.clone(),
                        completed.clone(),
                    ) else {
                        return Ok(());
                    };
                    associations.insert(id, association, now);
                }

                #[expect(
                    clippy::expect_used,
                    reason = "this task is the sole map owner and found or inserted this ID above"
                )]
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
