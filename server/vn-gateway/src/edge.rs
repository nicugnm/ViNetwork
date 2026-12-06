// SPDX-License-Identifier: MIT OR Apache-2.0
//! The edge driver: one [`Gateway`] over one `vn_net::Transport` (ADR-0002 rev 4 §D1 "the gateway codes against
//! `trait Transport`", §D2.7 cluster of one).
//!
//! [`Edge`] is sans-I/O like both halves. The host (the edge child of `vn-server`, or a test) feeds it datagrams and
//! the clock, sends what [`Edge::poll_routed`] yields (directly, or through an in-process relay with the routing
//! flags), carries the bus-facing outputs ([`Edge::drain`]: SessionBind, SessionClosed, subscriptions, ClientBatches,
//! service events, fetches, security windows) and answers SessionBind with [`Edge::on_session_bind`].
//!
//! What it maps:
//!
//! | `vn_net::ServerEvent` | gateway |
//! |---|---|
//! | `Connected{client, session, addr, user_data}` | [`Gateway::on_connected`] (T4 user-data check) |
//! | `Message{client, channel, data}` | [`Gateway::on_message`] (Hello before BOUND) |
//! | `Chunk{client, chunk_type, body}` | [`Gateway::on_chunk`] (OWNER, INPUT, TIMESYNC, BUDGET) |
//! | `Delivered` / `Lost` | [`Gateway::on_delivered`] / [`Gateway::on_lost`] (snapshot baselines) |
//! | `PathPromoted` | [`Gateway::on_path_promoted`] with a fresh `Transport::route_ticket` |
//! | `Disconnected` | [`Gateway::on_disconnected`] |
//! | `Security` | [`EdgeOutput::Net`] |
//!
//! and back: `Effect::Send` → `Transport::send` per reliable message and `send_chunk(track = true)` per SNAPSHOT
//! chunk (its token goes back through [`Gateway::on_snapshot_sent`]); `Effect::TimeSync` → `send_timesync`;
//! `Effect::Disconnect` → `disconnect` after one more transport update (so the queued Kick can leave first).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use vn_net::{RoutedTransmit, ServerEvent, Transport};
use vn_types::SessionId;

use crate::gateway::{Effect, Gateway};
use crate::session::BindResult;
use crate::types::ClientId;

/// Driver timing (`[INVENTED]` defaults).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EdgeConfig {
    /// World-tick housekeeping interval ([`Gateway::tick`], 30 Hz).
    pub tick_interval: Duration,
    /// How often link statistics feed the downstream budget (§D7: adjustments at most once per second).
    pub stats_interval: Duration,
}

impl Default for EdgeConfig {
    fn default() -> Self {
        Self {
            tick_interval: Duration::from_micros(33_333),
            stats_interval: Duration::from_secs(1),
        }
    }
}

/// Something the host carries out on the bus side.
#[derive(Debug, Clone, PartialEq)]
pub enum EdgeOutput {
    /// A gateway effect that is not transport work (SessionBind, SessionClosed, Subscribe, ToCell, …).
    Gateway(Effect),
    /// A transport security event (`net` family, already rate-limited by `vn-net`).
    Net(vn_net::SecurityEvent),
}

/// One gateway over one transport.
#[derive(Debug)]
pub struct Edge<T: Transport> {
    gw: Gateway,
    net: T,
    cfg: EdgeConfig,
    next_tick: Instant,
    next_stats: Instant,
    closing: Vec<ClientId>,
    /// `(packets_sent, packets_lost)` at the previous statistics sample, per connection (loss is per interval).
    last_link: HashMap<ClientId, (u64, u64)>,
    out: Vec<EdgeOutput>,
}

impl<T: Transport> Edge<T> {
    /// Drives `gw` over `net`.
    pub fn new(gw: Gateway, net: T, cfg: EdgeConfig, now: Instant) -> Self {
        Self {
            gw,
            net,
            cfg,
            next_tick: now,
            next_stats: now.checked_add(cfg.stats_interval).unwrap_or(now),
            closing: Vec::new(),
            last_link: HashMap::new(),
            out: Vec::new(),
        }
    }

    /// The gateway.
    pub fn gateway(&self) -> &Gateway {
        &self.gw
    }

    /// The gateway, for bus input (Cell deltas, partition updates, records, fault reports).
    pub fn gateway_mut(&mut self) -> &mut Gateway {
        &mut self.gw
    }

    /// The transport.
    pub fn transport(&self) -> &T {
        &self.net
    }

    /// The transport (configuration, inspection).
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.net
    }

    /// One datagram from `from` (a client address, possibly as relayed).
    pub fn handle_datagram(&mut self, now: Instant, from: SocketAddr, data: &[u8]) {
        self.net.handle_datagram(now, from, data);
        self.pump(now);
        self.execute(now);
    }

    /// `auth`'s answer to the `SessionBind` this edge emitted for `session`: marks the transport session BOUND
    /// (T12, REBIND becomes possible) and puts the generation-0 route ticket into `Welcome`.
    pub fn on_session_bind(&mut self, session: SessionId, result: BindResult, now: Instant) {
        let Some(conn) = self.gw.conn_of(session) else {
            return;
        };
        if !self.gw.is_binding(conn) {
            return;
        }
        let ticket = match result {
            BindResult::Bound { .. } => {
                if !self.net.mark_bound(conn) {
                    // The transport lost the client meanwhile; its Disconnected event follows.
                    return;
                }
                self.net.route_ticket(now, conn)
            }
            BindResult::Refused | BindResult::Invalid => None,
        };
        self.gw.on_session_bind(conn, result, ticket, now);
        self.execute(now);
    }

    /// Advances clocks: gateway housekeeping (30 Hz), frames (each client on its 20 Hz grid), link statistics, the
    /// transport's timers and packet building. Call at ≥ 60 Hz.
    pub fn update(&mut self, now: Instant) {
        self.pump(now);
        if now >= self.next_tick {
            self.gw.tick(now);
            let next = self
                .next_tick
                .checked_add(self.cfg.tick_interval)
                .unwrap_or(now);
            // Never run a backlog of ticks after a stall: resume on the grid from now.
            self.next_tick = if next <= now {
                now.checked_add(self.cfg.tick_interval).unwrap_or(now)
            } else {
                next
            };
        }
        self.gw.poll_frames(now);
        if now >= self.next_stats {
            self.next_stats = now.checked_add(self.cfg.stats_interval).unwrap_or(now);
            let conns: Vec<ClientId> = self.gw.connections().collect();
            self.last_link.retain(|c, _| conns.contains(c));
            for c in conns {
                let Some(st) = self.net.link_stats(c) else {
                    continue;
                };
                let (sent0, lost0) = self.last_link.get(&c).copied().unwrap_or((0, 0));
                self.last_link.insert(c, (st.packets_sent, st.packets_lost));
                let sent = st.packets_sent.saturating_sub(sent0);
                let lost = st.packets_lost.saturating_sub(lost0);
                #[allow(clippy::cast_precision_loss)]
                let loss = if sent == 0 {
                    0.0
                } else {
                    (lost as f64 / sent as f64).clamp(0.0, 1.0)
                };
                if let (Some(srtt), Some(min_rtt)) = (st.srtt, st.min_rtt) {
                    self.gw.on_transport_stats(c, loss, srtt, min_rtt, now);
                }
            }
        }
        self.execute(now);
        self.net.update(now);
        for c in std::mem::take(&mut self.closing) {
            self.net.disconnect(c);
        }
        self.pump(now);
        self.execute(now);
    }

    /// The next datagram to send, with the routing flags a relay in front needs.
    pub fn poll_routed(&mut self) -> Option<RoutedTransmit> {
        self.net.poll_routed()
    }

    /// Takes the bus-facing outputs.
    pub fn drain(&mut self) -> Vec<EdgeOutput> {
        std::mem::take(&mut self.out)
    }

    /// Sends an encoded S→C `0x0A VOICE` chunk unreliably to `player`, if bound on this gateway (ADR-0011 §D4).
    pub fn send_voice(&mut self, player: vn_types::PlayerId, body: &[u8]) -> bool {
        let Some(conn) = self.gw.conn_for_player(player) else {
            return false;
        };
        self.net
            .send_chunk(conn, &vn_proto::vnp::Chunk::Voice(body), false)
            .is_ok()
    }

    fn pump(&mut self, now: Instant) {
        while let Some(ev) = self.net.poll_event() {
            match ev {
                ServerEvent::Connected {
                    client,
                    session,
                    addr,
                    user_data,
                } => match SessionId::new(session) {
                    Ok(sid) => self.gw.on_connected(client, sid, addr, &user_data, now),
                    // netcode client id 0 is never a SessionId (auth never issues it).
                    Err(_) => self.net.disconnect(client),
                },
                ServerEvent::Message {
                    client,
                    channel,
                    data,
                } => self.gw.on_message(client, channel, &data, now),
                ServerEvent::Chunk {
                    client,
                    chunk_type,
                    body,
                } => self.gw.on_chunk(client, chunk_type, &body, now),
                ServerEvent::Delivered { client, token } => self.gw.on_delivered(client, token),
                ServerEvent::Lost { client, token } => self.gw.on_lost(client, token),
                ServerEvent::PathPromoted { client, to, .. } => {
                    let ticket = self.net.route_ticket(now, client);
                    self.gw.on_path_promoted(client, to, ticket);
                }
                ServerEvent::PathStalled { client } => {
                    tracing::debug!(target: "vn::gateway", slot = client.slot(), "path stalled");
                }
                ServerEvent::Disconnected { client, .. } => self.gw.on_disconnected(client, now),
                ServerEvent::Security(e) => self.out.push(EdgeOutput::Net(e)),
            }
        }
    }

    fn execute(&mut self, now: Instant) {
        for e in self.gw.drain_effects() {
            match e {
                Effect::Send { conn, frame } => {
                    for (ch, msg) in &frame.messages {
                        if let Err(err) = self.net.send(conn, *ch, msg) {
                            tracing::debug!(target: "vn::gateway", ?err, "reliable send refused");
                        }
                    }
                    for snap in &frame.snapshots {
                        let token = self
                            .net
                            .send_chunk(conn, &snap.chunk(), true)
                            .ok()
                            .flatten();
                        self.gw.on_snapshot_sent(conn, snap.id, token);
                    }
                }
                Effect::Disconnect { conn, .. } => self.closing.push(conn),
                Effect::TimeSync {
                    conn,
                    client_time_us,
                    server_tick,
                    tick_phase,
                } => {
                    let _ =
                        self.net
                            .send_timesync(now, conn, client_time_us, server_tick, tick_phase);
                }
                other => self.out.push(EdgeOutput::Gateway(other)),
            }
        }
    }
}
