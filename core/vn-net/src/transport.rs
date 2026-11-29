// SPDX-License-Identifier: MIT OR Apache-2.0
//! `trait Transport` (ADR-0002 rev 4 §D1): the gateway codes against this, so a challenger that wins the §D11
//! benchmark gate (ENet + AEAD wrapper, GNS, QUIC DATAGRAM) replaces `vn-net` without touching replication or
//! scripting. It is sans-IO, like [`Server`].
//!
//! The session-level calls (`mark_bound`, `route_ticket`, `send_timesync`, `link_stats`, `poll_routed`) are what a
//! gateway needs beyond moving bytes: T12 binding gates REBIND, route tickets go into `Welcome`/`RouteTicket`,
//! TIMESYNC arms path liveness (§D2.5 step 5), link statistics drive the §D7 downstream budget, and the routing
//! flags tell a relay in front which destinations the gateway vouches for (T9 3× bound).

use std::net::SocketAddr;
use std::time::Instant;

use vn_proto::channel::ChannelId;
use vn_proto::vnp::Chunk;
use vn_proto::vnr::ROUTE_TICKET_BYTES;

use crate::conn::{SendError, SendToken};
use crate::event::Transmit;
use crate::server::{ClientId, LinkStats, RoutedTransmit, Server, ServerEvent};

/// The server side of a ViNetwork transport.
pub trait Transport {
    /// Handles one received datagram.
    fn handle_datagram(&mut self, now: Instant, from: SocketAddr, data: &[u8]);
    /// Advances timers and builds outgoing packets.
    fn update(&mut self, now: Instant);
    /// Next datagram to send.
    fn poll_transmit(&mut self) -> Option<Transmit>;
    /// Next event.
    fn poll_event(&mut self) -> Option<ServerEvent>;
    /// Queues a message on a channel.
    fn send(&mut self, client: ClientId, channel: ChannelId, data: &[u8]) -> Result<(), SendError>;
    /// Queues a structured unreliable chunk.
    fn send_chunk(
        &mut self,
        client: ClientId,
        chunk: &Chunk<'_>,
        track: bool,
    ) -> Result<Option<SendToken>, SendError>;
    /// Disconnects a client.
    fn disconnect(&mut self, client: ClientId);

    /// Next datagram with its routing flags. Transports that cannot tell report every destination unvalidated.
    fn poll_routed(&mut self) -> Option<RoutedTransmit> {
        self.poll_transmit().map(|transmit| RoutedTransmit {
            transmit,
            validated: false,
            close: false,
        })
    }
    /// Marks a session BOUND (after `auth` accepted SessionBind, T12). False if the client is gone.
    fn mark_bound(&mut self, _client: ClientId) -> bool {
        false
    }
    /// A sealed route ticket for the client's current path generation, if REBIND is configured.
    fn route_ticket(
        &mut self,
        _now: Instant,
        _client: ClientId,
    ) -> Option<[u8; ROUTE_TICKET_BYTES]> {
        None
    }
    /// Queues a TIMESYNC (and arms path liveness where the transport has it).
    fn send_timesync(
        &mut self,
        _now: Instant,
        _client: ClientId,
        _client_time_us: u32,
        _server_tick: u32,
        _tick_phase: u16,
    ) -> Result<(), SendError> {
        Ok(())
    }
    /// Link statistics of a client.
    fn link_stats(&self, _client: ClientId) -> Option<LinkStats> {
        None
    }
    /// The client's validated address.
    fn client_addr(&self, _client: ClientId) -> Option<SocketAddr> {
        None
    }
}

impl Transport for Server {
    fn handle_datagram(&mut self, now: Instant, from: SocketAddr, data: &[u8]) {
        Server::handle_datagram(self, now, from, data);
    }
    fn update(&mut self, now: Instant) {
        Server::update(self, now);
    }
    fn poll_transmit(&mut self) -> Option<Transmit> {
        Server::poll_transmit(self)
    }
    fn poll_event(&mut self) -> Option<ServerEvent> {
        Server::poll_event(self)
    }
    fn send(&mut self, client: ClientId, channel: ChannelId, data: &[u8]) -> Result<(), SendError> {
        Server::send(self, client, channel, data)
    }
    fn send_chunk(
        &mut self,
        client: ClientId,
        chunk: &Chunk<'_>,
        track: bool,
    ) -> Result<Option<SendToken>, SendError> {
        Server::send_chunk(self, client, chunk, track)
    }
    fn disconnect(&mut self, client: ClientId) {
        Server::disconnect(self, client);
    }
    fn poll_routed(&mut self) -> Option<RoutedTransmit> {
        Server::poll_routed(self)
    }
    fn mark_bound(&mut self, client: ClientId) -> bool {
        Server::mark_bound(self, client)
    }
    fn route_ticket(&mut self, now: Instant, client: ClientId) -> Option<[u8; ROUTE_TICKET_BYTES]> {
        Server::route_ticket(self, now, client)
    }
    fn send_timesync(
        &mut self,
        now: Instant,
        client: ClientId,
        client_time_us: u32,
        server_tick: u32,
        tick_phase: u16,
    ) -> Result<(), SendError> {
        Server::send_timesync(self, now, client, client_time_us, server_tick, tick_phase)
    }
    fn link_stats(&self, client: ClientId) -> Option<LinkStats> {
        Server::link_stats(self, client)
    }
    fn client_addr(&self, client: ClientId) -> Option<SocketAddr> {
        Server::client_addr(self, client)
    }
}
