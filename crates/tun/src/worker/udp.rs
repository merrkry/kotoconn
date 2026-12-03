use super::Worker;
use crate::{
    packet::{FlowId, FlowKey, Packet, RouteKey},
    transmit::Transmit,
    udp,
};
use anyhow::Result;
use kotoconn_protocol::{self as p, Scope, queue};
use smoltcp::wire::IpProtocol;
use std::sync::Arc;
use tokio::sync::mpsc;

pub(super) struct UdpEntry {
    pub packets: Option<queue::Sender<p::Packet>>,
    pub scope: Scope,
    pub generation: u64,
    pub direct: Option<crate::udp_direct::Direct>,
    pub blocked: u64,
}

impl Drop for UdpEntry {
    fn drop(&mut self) {
        self.scope.close();
    }
}

pub(super) struct Completion {
    tx: mpsc::UnboundedSender<(FlowKey, u64)>,
    flow: FlowKey,
    generation: u64,
}

impl Drop for Completion {
    fn drop(&mut self) {
        let _ = self.tx.send((self.flow, self.generation));
    }
}

impl Worker {
    pub(super) fn remove_udp(&mut self, flow: &FlowKey) -> Option<UdpEntry> {
        let entry = self.udp.remove(flow)?;
        self.clear_blocked(entry.blocked);
        Some(entry)
    }

    pub(super) fn drive_udp(&mut self, flow: FlowKey, generation: u64) {
        let Some(entry) = self
            .udp
            .get_mut(&flow)
            .filter(|entry| entry.generation == generation)
        else {
            return;
        };
        if entry.direct.is_none() {
            return;
        }
        let old_blocked = std::mem::take(&mut entry.blocked);
        self.clear_blocked(old_blocked);
        // SAFETY: `entry` and `entry.direct` were checked above.
        let entry = self.udp.get_mut(&flow).expect("live UDP entry");
        let progress = if entry.scope.is_closed() {
            crate::udp_direct::Progress::Closed
        } else {
            entry
                .direct
                .as_mut()
                .expect("direct UDP")
                .poll(&self.output)
        };
        match progress {
            crate::udp_direct::Progress::Idle => {}
            crate::udp_direct::Progress::Blocked(bytes) => {
                let seq = self.next_blocked_seq();
                // SAFETY: `entry` was just looked up and not removed.
                self.udp.get_mut(&flow).expect("live UDP entry").blocked = seq;
                self.blocked
                    .insert(seq, (FlowId::Udp(flow, generation), bytes));
            }
            crate::udp_direct::Progress::Closed => {
                self.udp.remove(&flow);
            }
        }
    }

    pub(super) fn handle_udp(
        &mut self,
        packet: Packet<'_>,
        frame: Option<&crate::Received>,
        verified: bool,
    ) -> Result<bool> {
        let Some((flow, payload)) = packet.udp_with_checksum(verified) else {
            return Ok(false);
        };
        let owner = self
            .shared
            .owner(RouteKey::Flow(u8::from(IpProtocol::Udp), flow));
        if owner != self.id {
            self.forward_packet(packet, owner);
            return Ok(false);
        }
        let backing = packet
            .owned_bytes()
            .or_else(|| frame.map(|frame| &frame.bytes));

        if self.udp.get(&flow).is_some_and(|e| e.scope.is_closed()) {
            self.remove_udp(&flow);
        }

        if !self.udp.contains_key(&flow) {
            if self.udp.len() >= self.limits.max_udp_flows {
                self.stats.capacity_drops += 1;
                return Ok(false);
            }
            let generation = self.next_generation();
            let scope = self.context.scope.child();
            let lifetime = p::UdpSession::new(scope.clone(), self.context.udp_idle_timeout);
            let activity = lifetime.activity();
            let (mut association, mut driver) = p::packet_pair(scope.clone());
            association.session_activity = Some(activity.clone());
            association.single_target = Some(p::target(flow.destination));
            association.worker = Some(Arc::new(crate::udp_direct::Handoff {
                flow,
                generation,
                sender: self.transfers.clone(),
                scope: scope.clone(),
            }));
            let packets = driver.tx.clone();
            let replies = driver.take_receiver();
            // The worker task owns association shutdown. Retain only the
            // reply receiver so native handoff can free the ingress queue.
            driver.disarm();
            drop(driver);
            let handler = self.context.handler.clone();
            let output = self.output.clone();
            let completion = Completion {
                tx: self.done.clone(),
                flow,
                generation,
            };
            let stopping = self.context.stopping.clone();
            let reply_activity = activity.clone();
            scope.spawn(async move {
                let _completion = completion;
                let replies = udp_replies(flow, replies, output, reply_activity);
                lifetime
                    .run(async {
                        tokio::select! {
                            _ = stopping.cancelled() => Ok(()),
                            result = handler.udp(flow.source, association) => result,
                            result = replies => result,
                        }
                    })
                    .await
            })?;

            self.udp.insert(
                flow,
                UdpEntry {
                    packets: Some(packets),
                    direct: None,
                    blocked: 0,
                    scope,
                    generation,
                },
            );
        }

        // SAFETY: The flow was found or inserted above. Only
        // dispatch mutates this map; tasks only send completions.
        debug_assert!(self.udp.contains_key(&flow));
        let entry = self.udp.get_mut(&flow).expect("admitted UDP flow");
        let segment = frame
            .and_then(|frame| frame.udp_segment_size)
            .map(usize::from)
            .unwrap_or(payload.len().max(1));
        // Empty UDP payloads are still one complete datagram.
        let mut parts = payload.chunks(segment).peekable();
        let mut first = true;
        while first || parts.peek().is_some() {
            first = false;
            let payload = parts.next().unwrap_or(&[]);
            if let Some(direct) = &mut entry.direct {
                let payload = backing
                    .and_then(|source| crate::storage::view(source, payload))
                    .unwrap_or_else(|| self.pool.copy(payload));
                if !direct.enqueue(p::Packet {
                    target: p::target(flow.destination),
                    payload,
                }) {
                    self.stats.capacity_drops += 1;
                }
                continue;
            }
            // SAFETY: Only this worker installs direct I/O and removes
            // its old queue. The direct branch above handles that state.
            let packets = entry.packets.as_ref().expect("queued UDP transport");
            let Ok(permit) = packets.try_reserve(payload.len()) else {
                self.stats.capacity_drops += 1;
                return Ok(false);
            };
            let payload = backing
                .and_then(|source| crate::storage::view(source, payload))
                .unwrap_or_else(|| self.pool.copy(payload));
            permit.send(p::Packet {
                target: p::target(flow.destination),
                payload,
            });
        }
        Ok(true)
    }
}

pub(super) async fn udp_replies(
    flow: FlowKey,
    mut replies: queue::Receiver<p::Packet>,
    output: queue::Sender<Transmit>,
    activity: p::Activity,
) -> Result<()> {
    let mut batch = Vec::new();
    while replies.recv_many(&mut batch, 32).await != 0 {
        let mut pending = batch.drain(..).peekable();
        while let Some(packet) = pending.next() {
            let Ok(source) = p::socket_addr(&packet.target) else {
                continue;
            };
            let Some((source, destination)) = udp::reply_flow(flow, source) else {
                continue;
            };
            let mut bytes = packet.payload.len() + 48;
            let mut payload = vec![packet.payload];
            while let Some(next) = pending.peek() {
                if next.target != packet.target || bytes + next.payload.len() + 48 > 65536 {
                    break;
                }
                bytes += next.payload.len() + 48;
                // SAFETY: peek found this packet in the local receive batch.
                payload.push(pending.next().expect("peeked UDP reply").payload);
            }
            // Only this association waits for output capacity; shared ingress
            // keeps receiving other connections while the whole batch is pending.
            output
                .send(Transmit::Datagrams {
                    source,
                    destination,
                    payload,
                })
                .await?;
            activity.record();
        }
    }
    Ok(())
}
