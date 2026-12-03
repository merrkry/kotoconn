use super::{BlockedToken, Worker};
use crate::{
    packet::{FlowId, FlowKey, Packet, RouteKey},
    tcp,
};
use anyhow::Result;
use kotoconn_protocol::{self as p, ServerContext};
use smoltcp::wire::TcpControl;
use tokio::time::Instant;

pub(super) struct TcpEntry {
    pub connection: tcp::Connection,
    pub generation: u64,
    pub deadline: Option<Instant>,
    pub blocked: Option<BlockedToken>,
    pub half_open: bool,
    pub _tracking: Option<p::WorkGuard>,
}

fn spawn_tcp_handler(
    context: &ServerContext,
    flow: FlowKey,
    stream: tcp::Stream,
) -> Result<p::WorkGuard> {
    let session = context.scope.child();
    let tracking = session.track()?;
    let handler = context.handler.clone();
    let admission_scope = session.clone();
    session.spawn(async move {
        handler
            .tcp(
                flow.source,
                p::target(flow.destination),
                Box::pin(stream),
                admission_scope,
            )
            .await
    })?;
    Ok(tracking)
}

impl Worker {
    pub(super) fn remove_tcp(&mut self, flow: &FlowKey) -> Option<TcpEntry> {
        let entry = self.tcp.remove(flow)?;
        if entry.half_open {
            debug_assert!(self.half_open_tcp > 0);
            self.half_open_tcp -= 1;
        }
        if let Some(at) = entry.deadline {
            self.timers.remove(&(at, entry.generation));
        }
        self.blocked.remove(entry.blocked);
        Some(entry)
    }

    pub(super) fn drive_tcp(&mut self, flow: FlowKey, generation: u64, now: Instant) {
        let Some(entry) = self
            .tcp
            .get_mut(&flow)
            .filter(|e| e.generation == generation)
        else {
            return;
        };
        if let Some(at) = entry.deadline.take() {
            self.timers.remove(&(at, generation));
        }
        // Ingress or application readiness can supersede an output wait.
        // Remove its single blocked record immediately in O(log B).
        self.blocked.remove(entry.blocked.take());

        entry.connection.begin_turn();
        let turn = entry
            .connection
            .poll(now, self.stopping, &self.output, &mut self.arena);

        if let Some(stream) = turn.accepted {
            debug_assert!(entry.half_open);
            debug_assert!(self.half_open_tcp > 0);
            entry.half_open = false;
            self.half_open_tcp -= 1;
            if !matches!(turn.progress, tcp::Progress::Closed) {
                match spawn_tcp_handler(&self.context, flow, stream) {
                    Ok(tracking) => entry._tracking = Some(tracking),
                    Err(_) => {
                        // Scope closed concurrently; dropping `stream` already set
                        // `shared.abort` and woke this flow for prompt cleanup.
                    }
                }
            }
        }

        match turn.progress {
            tcp::Progress::Idle(deadline) => {
                entry.deadline = deadline;
                if let Some(at) = deadline {
                    self.timers.insert((at, generation), flow);
                }
            }
            tcp::Progress::Again => entry.connection.wake(),
            tcp::Progress::Blocked(bytes) => {
                entry.blocked = Some(self.blocked.insert(FlowId::Tcp(flow, generation), bytes));
            }
            tcp::Progress::Closed => {
                self.remove_tcp(&flow);
            }
        }
    }

    pub(super) fn handle_tcp(
        &mut self,
        packet: Packet<'_>,
        frame: Option<&crate::Received>,
        verified: bool,
        now: Instant,
    ) -> Result<bool> {
        let Some((flow, repr)) = packet.tcp_with_checksum(verified) else {
            return Ok(false);
        };
        let owner = self.shared.owner(RouteKey::tcp(flow));
        if owner != self.id {
            self.forward_packet(packet, owner);
            return Ok(false);
        }
        let backing = packet
            .owned_bytes()
            .or_else(|| frame.map(|frame| &frame.bytes));

        let mut initial_sequence = None;
        if !self.stopping
            && repr.control == TcpControl::Syn
            && repr.ack_number.is_none()
            && self.half_open_tcp < self.limits.max_half_open_tcp
            && let Some(entry) = self.tcp.get(&flow).filter(|e| e.connection.is_time_wait())
        {
            // FIN and the next SYN can arrive in the same receive batch.
            // Publish the old EOF before deciding whether it can retire.
            self.drive_tcp(flow, entry.generation, now);
            initial_sequence = self
                .tcp
                .get(&flow)
                .and_then(|entry| entry.connection.reuse_sequence(&packet.ip, &repr));
            if initial_sequence.is_some() {
                self.remove_tcp(&flow);
            }
        }

        if !self.tcp.contains_key(&flow) {
            if repr.control != TcpControl::Syn || repr.ack_number.is_some() || self.stopping {
                let _ = tcp::reject(&mut self.arena, &self.output, &packet.ip, &repr);
                return Ok(false);
            }
            if self.half_open_tcp >= self.limits.max_half_open_tcp
                || self.tcp.len() >= self.limits.max_tcp_flows
            {
                self.stats.capacity_drops += 1;
                return Ok(false);
            }

            let generation = self.next_generation();
            let mut connection = tcp::Connection::new(
                flow,
                self.link,
                self.ready.clone(),
                generation,
                self.pool.clone(),
            )?;
            if let Some(sequence) = initial_sequence {
                connection.set_initial_sequence(sequence);
            }
            self.half_open_tcp += 1;
            self.tcp.insert(
                flow,
                TcpEntry {
                    connection,
                    generation,
                    deadline: None,
                    blocked: None,
                    half_open: true,
                    _tracking: None,
                },
            );
        }

        #[expect(
            clippy::expect_used,
            reason = "flow was admitted above and only this worker mutates self.tcp"
        )]
        self.tcp
            .get_mut(&flow)
            .expect("admitted TCP flow missing")
            .connection
            .input_owned(
                &packet,
                &repr,
                backing.cloned(),
                now,
                &self.output,
                &mut self.arena,
            );
        Ok(true)
    }
}
