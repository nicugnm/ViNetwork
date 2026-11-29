// SPDX-License-Identifier: MIT OR Apache-2.0
//! `trait Transport` (ADR-0002 rev 4 §D1): the gateway codes against this, so a challenger that wins the §D11
//! benchmark gate (ENet + AEAD wrapper, GNS, QUIC DATAGRAM) replaces `vn-net` without touching replication or
//! scripting. It is sans-IO, like [`Server`].

use std::net::SocketAddr;
use std::time::Instant;

use vn_proto::channel::ChannelId;
use vn_proto::vnp::Chunk;

use crate::conn::{SendError, SendToken};
use crate::event::Transmit;
use crate::server::{ClientId, Server, ServerEvent};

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
}
