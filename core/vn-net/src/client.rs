// SPDX-License-Identifier: MIT OR Apache-2.0
//! The client endpoint: netcode 1.03 client state machine + VNP connection + the client half of REBIND
//! (ADR-0002 rev 4 §D4 "Client", §D2.5 step 4, §D7).
//!
//! ```text
//! DISCONNECTED → SENDING_REQUEST(j, 2 s → j+1) → SENDING_RESPONSE → CONNECTED
//!   CONNECTED ─1 s silence (route ticket held)→ REBIND every 600 ms, new sequence each ─challenge→ answer ─traffic→ CONNECTED
//!   errors: TokenExpired, InvalidToken, ConnectionTimedOut, ResponseTimedOut, RequestTimedOut, Denied
//! ```
//!
//! M1 scope: the client re-sends REBIND to the same server address (cluster of one; the path change is on the
//! client side, e.g. a NAT rebinding). `TODO(M3)`: move to the next relay of the token's subset and to
//! `/resume` after ≈3 s of failed REBINDs (ADR-0002 §D4, contracts §5.7 T5/T7).

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use tracing::debug;

use vn_proto::channel::ChannelId;
use vn_proto::netcode::{
    self, CHALLENGE_BODY_BYTES, ChallengeBody, ConnectToken, EncryptedPacket, KeepAliveBody,
    PacketType, Receiver,
};
use vn_proto::vnp::{Chunk, PathChunk, PathKind, TimeSync, chunk_type};
use vn_proto::vnr::{self, ROUTE_TICKET_BYTES};

use crate::conn::{ConnEvent, Connection, ConnectionConfig, SendError, SendToken};
use crate::crypto::{self, Key};
use crate::event::Transmit;
use crate::packet::{open_packet, seal_packet};
use crate::replay::ReplayWindow;

/// Client configuration (`[INVENTED]` defaults from ADR-0002 §D3, §D4, §D7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientConfig {
    /// Protocol id.
    pub protocol_id: u64,
    /// Request/response retransmission interval (10 Hz).
    pub handshake_interval: Duration,
    /// Move to the next token address after this long without progress (2 s, §D3).
    pub next_address_after: Duration,
    /// Keep-alive after this much send idleness.
    pub keep_alive_interval: Duration,
    /// Redundant disconnect packets.
    pub disconnect_redundancy: u8,
    /// VNP connection settings.
    pub connection: ConnectionConfig,
    /// Start REBIND after this much silence (1 s).
    pub rebind_after_silence: Duration,
    /// Interval between REBIND attempts (≤ 600 ms each).
    pub rebind_interval: Duration,
    /// Answer challenges only for REBINDs issued within this window (3 s).
    pub rebind_id_ttl: Duration,
    /// Event queue bound.
    pub max_events: usize,
    /// Answer every server TIMESYNC at once with a client TIMESYNC echoing its `path_token` (default on). The
    /// server stops sending payloads on a path that echoes nothing for 2 s (§D2.5 step 5), so a host that sends its
    /// own TIMESYNCs may turn this off. [INVENTED default]
    pub auto_timesync_echo: bool,
    /// Deterministic RNG seed (tests).
    pub rng_seed: Option<[u8; 32]>,
}

impl ClientConfig {
    /// Defaults for `protocol_id`.
    pub const fn new(protocol_id: u64) -> Self {
        Self {
            protocol_id,
            handshake_interval: Duration::from_millis(100),
            next_address_after: Duration::from_secs(2),
            keep_alive_interval: Duration::from_millis(100),
            disconnect_redundancy: 10,
            connection: ConnectionConfig::client(),
            rebind_after_silence: Duration::from_secs(1),
            rebind_interval: Duration::from_millis(600),
            rebind_id_ttl: Duration::from_secs(3),
            max_events: 65_536,
            auto_timesync_echo: true,
            rng_seed: None,
        }
    }
}

/// Client state (netcode 1.03 states; negative netcode states are the error variants).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClientState {
    /// Connect token expired before connecting (−6).
    TokenExpired,
    /// The connect token is invalid (−5).
    InvalidToken,
    /// The connection timed out (−4).
    ConnectionTimedOut,
    /// No keep-alive after the challenge response (−3).
    ResponseTimedOut,
    /// No challenge after the request (−2).
    RequestTimedOut,
    /// The server denied the connection (−1).
    Denied,
    /// Not connected (0).
    Disconnected,
    /// Sending connection requests (1).
    SendingRequest,
    /// Sending challenge responses (2).
    SendingResponse,
    /// Connected (3).
    Connected,
}

impl ClientState {
    /// True for error states.
    pub const fn is_error(self) -> bool {
        matches!(
            self,
            ClientState::TokenExpired
                | ClientState::InvalidToken
                | ClientState::ConnectionTimedOut
                | ClientState::ResponseTimedOut
                | ClientState::RequestTimedOut
                | ClientState::Denied
        )
    }
}

/// Client events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientEvent {
    /// Connected; netcode client index and slots.
    Connected {
        /// Slot.
        client_index: u32,
        /// Slots.
        max_clients: u32,
    },
    /// A message.
    Message {
        /// Channel.
        channel: ChannelId,
        /// Bytes.
        data: Vec<u8>,
    },
    /// A structured chunk (SNAPSHOT, PROXY, TIMESYNC, BUDGET) with its validated body.
    Chunk {
        /// Chunk type.
        chunk_type: u8,
        /// Body.
        body: Vec<u8>,
    },
    /// A tracked send was acknowledged.
    Delivered(SendToken),
    /// A tracked send was lost or not sent.
    Lost(SendToken),
    /// A REBIND was sent.
    RebindSent {
        /// Its id.
        rebind_id: u64,
    },
    /// A PATH challenge for one of our REBINDs was answered.
    ChallengeAnswered {
        /// The REBIND id.
        rebind_id: u64,
    },
    /// The client left the connected or connecting states.
    Disconnected {
        /// The state it ended in.
        state: ClientState,
    },
}

/// A connect call was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ClientError {
    /// The token is for another protocol id.
    #[error("connect token is for another protocol")]
    WrongProtocol,
    /// The token is malformed.
    #[error(transparent)]
    Malformed(#[from] vn_proto::ProtoError),
}

struct Attempt {
    index: usize,
    salt: [u8; 8],
    server_nonce: Option<[u8; 8]>,
    c2s: Option<Key>,
    s2c: Option<Key>,
    started: Instant,
    challenge: Option<[u8; CHALLENGE_BODY_BYTES]>,
    last_send: Option<Instant>,
}

/// The client endpoint.
pub struct Client {
    cfg: ClientConfig,
    rng: StdRng,
    state: ClientState,
    token: Option<ConnectToken>,
    connect_started: Option<Instant>,
    attempt: Option<Attempt>,
    send_seq: u64,
    replay: ReplayWindow,
    conn: Option<Connection>,
    client_index: u32,
    max_clients: u32,
    last_recv: Option<Instant>,
    last_send: Option<Instant>,
    route_ticket: Option<[u8; ROUTE_TICKET_BYTES]>,
    rebinds: VecDeque<(u64, Instant, SocketAddr)>,
    last_rebind_sent: Option<Instant>,
    last_path_token: u32,
    interp_delay: u8,
    events: VecDeque<ClientEvent>,
    transmits: VecDeque<Transmit>,
}

impl core::fmt::Debug for Client {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Client")
            .field("state", &self.state)
            .field("server", &self.server_addr())
            .finish_non_exhaustive()
    }
}

impl Client {
    /// A disconnected client.
    pub fn new(cfg: ClientConfig) -> Self {
        let rng = match cfg.rng_seed {
            Some(seed) => StdRng::from_seed(seed),
            None => rand::make_rng::<StdRng>(),
        };
        Self {
            cfg,
            rng,
            state: ClientState::Disconnected,
            token: None,
            connect_started: None,
            attempt: None,
            send_seq: 0,
            replay: ReplayWindow::default(),
            conn: None,
            client_index: 0,
            max_clients: 0,
            last_recv: None,
            last_send: None,
            route_ticket: None,
            rebinds: VecDeque::new(),
            last_rebind_sent: None,
            last_path_token: 0,
            interp_delay: 50,
            events: VecDeque::new(),
            transmits: VecDeque::new(),
        }
    }

    /// Current state.
    pub fn state(&self) -> ClientState {
        self.state
    }

    /// The server address of the current attempt.
    pub fn server_addr(&self) -> Option<SocketAddr> {
        let t = self.token.as_ref()?;
        let i = self.attempt.as_ref().map_or(0, |a| a.index);
        t.server_addresses.as_slice().get(i).copied()
    }

    /// The VNP connection once connected.
    pub fn connection(&self) -> Option<&Connection> {
        self.conn.as_ref()
    }

    /// Takes the next event.
    pub fn poll_event(&mut self) -> Option<ClientEvent> {
        self.events.pop_front()
    }

    /// Takes the next datagram to send.
    pub fn poll_transmit(&mut self) -> Option<Transmit> {
        self.transmits.pop_front()
    }

    fn push_event(&mut self, e: ClientEvent) {
        if self.events.len() < self.cfg.max_events {
            self.events.push_back(e);
        }
    }

    fn transmit(&mut self, to: SocketAddr, data: Vec<u8>, now: Instant) {
        self.last_send = Some(now);
        self.transmits.push_back(Transmit { to, data });
    }

    /// Starts connecting with a connect token (2,048 bytes from `/join`).
    pub fn connect(&mut self, now: Instant, token: ConnectToken) -> Result<(), ClientError> {
        if token.protocol_id != self.cfg.protocol_id {
            self.state = ClientState::InvalidToken;
            return Err(ClientError::WrongProtocol);
        }
        self.reset_session();
        self.token = Some(token);
        self.connect_started = Some(now);
        self.start_attempt(now, 0);
        Ok(())
    }

    /// Decodes a 2,048-byte token and connects.
    pub fn connect_bytes(&mut self, now: Instant, token: &[u8]) -> Result<(), ClientError> {
        match ConnectToken::decode(token) {
            Ok(t) => self.connect(now, t),
            Err(e) => {
                self.state = ClientState::InvalidToken;
                Err(ClientError::Malformed(e))
            }
        }
    }

    fn reset_session(&mut self) {
        self.send_seq = 0;
        self.replay = ReplayWindow::default();
        self.conn = None;
        self.route_ticket = None;
        self.rebinds.clear();
        self.last_rebind_sent = None;
        self.last_recv = None;
    }

    fn start_attempt(&mut self, now: Instant, index: usize) {
        let mut salt = [0u8; 8];
        self.rng.fill_bytes(&mut salt);
        self.attempt = Some(Attempt {
            index,
            salt,
            server_nonce: None,
            c2s: None,
            s2c: None,
            started: now,
            challenge: None,
            last_send: None,
        });
        self.send_seq = 0;
        self.replay = ReplayWindow::default();
        self.state = ClientState::SendingRequest;
    }

    /// Next token address, or the terminal `failure` state.
    fn next_address_or(&mut self, now: Instant, failure: ClientState) {
        let count = self
            .token
            .as_ref()
            .map_or(0, |t| t.server_addresses.as_slice().len());
        let next = self
            .attempt
            .as_ref()
            .map_or(0, |a| a.index)
            .saturating_add(1);
        if next < count {
            debug!(next, "trying the next server address");
            self.start_attempt(now, next);
        } else {
            self.fail(failure);
        }
    }

    fn fail(&mut self, state: ClientState) {
        self.state = state;
        self.attempt = None;
        self.conn = None;
        self.push_event(ClientEvent::Disconnected { state });
    }

    /// Sets the route ticket from `Welcome` or `RouteTicket` (enables REBIND).
    pub fn set_route_ticket(&mut self, ticket: [u8; ROUTE_TICKET_BYTES]) {
        self.route_ticket = Some(ticket);
    }

    /// Queues a reliable or unreliable-sequenced message (by channel).
    pub fn send(&mut self, channel: ChannelId, data: &[u8]) -> Result<(), SendError> {
        let conn = self.conn.as_mut().ok_or(SendError::NotConnected)?;
        if channel.spec().delivery.is_reliable() {
            conn.send_reliable(channel, data)
        } else {
            conn.send_unreliable(channel, data, false).map(|_| ())
        }
    }

    /// Queues a structured chunk (OWNER, INPUT, BUDGET, extension).
    pub fn send_chunk(
        &mut self,
        chunk: &Chunk<'_>,
        track: bool,
    ) -> Result<Option<SendToken>, SendError> {
        if matches!(chunk, Chunk::Path(_) | Chunk::TimeSync(_)) {
            return Err(SendError::Protocol(vn_proto::ProtoError::Invalid(
                "PATH and TIMESYNC are generated by vn-net",
            )));
        }
        self.conn
            .as_mut()
            .ok_or(SendError::NotConnected)?
            .send_chunk(chunk, track)
    }

    /// Sets the interpolation delay automatic TIMESYNC echoes report, in 2 ms units (default 50 = 100 ms; the
    /// server clamps to 66-200 ms, V8).
    pub fn set_interp_delay(&mut self, units_2ms: u8) {
        self.interp_delay = units_2ms;
    }

    /// Queues a TIMESYNC echoing the last `path_token` received (§D2.5 step 5).
    pub fn send_timesync(
        &mut self,
        client_time_us: u32,
        server_tick: u32,
        tick_phase: u16,
        interp_delay: u8,
    ) -> Result<(), SendError> {
        let echo = self.last_path_token;
        self.conn
            .as_mut()
            .ok_or(SendError::NotConnected)?
            .send_chunk(
                &Chunk::TimeSync(TimeSync::ClientToServer {
                    client_time_us,
                    server_tick,
                    tick_phase,
                    interp_delay,
                    echo,
                }),
                false,
            )
            .map(|_| ())
    }

    /// Disconnects, sending redundant disconnect packets once keys exist.
    pub fn disconnect(&mut self, now: Instant) {
        let protocol_id = self.cfg.protocol_id;
        if let (Some(to), Some(key)) = (
            self.server_addr(),
            self.attempt.as_ref().and_then(|a| a.c2s.clone()),
        ) {
            for _ in 0..self.cfg.disconnect_redundancy {
                let seq = self.send_seq;
                self.send_seq = self.send_seq.wrapping_add(1);
                if let Some(p) =
                    seal_packet(&key, protocol_id, PacketType::Disconnect, seq, None, &[])
                {
                    self.transmit(to, p, now);
                }
            }
        }
        self.fail(ClientState::Disconnected);
    }

    // -----------------------------------------------------------------------------------------------------------
    // Ingress
    // -----------------------------------------------------------------------------------------------------------

    /// Handles one received datagram.
    pub fn handle_datagram(&mut self, now: Instant, from: SocketAddr, data: &[u8]) {
        if Some(from) != self.server_addr() {
            return;
        }
        let Ok(pkt) = netcode::parse_encrypted(data, Receiver::Client) else {
            return;
        };
        match (self.state, pkt.packet_type) {
            (
                ClientState::SendingRequest,
                PacketType::ConnectionChallenge | PacketType::ConnectionDenied,
            ) => {
                self.on_challenge_or_denied(now, &pkt);
            }
            (ClientState::SendingResponse, PacketType::ConnectionDenied) => {
                let Some(a) = self.attempt.as_ref() else {
                    return;
                };
                if a.server_nonce != pkt.server_nonce {
                    return;
                }
                let Some(s2c) = a.s2c.as_ref() else {
                    return;
                };
                if open_packet(s2c, self.cfg.protocol_id, &pkt).is_some() {
                    self.next_address_or(now, ClientState::Denied);
                }
            }
            (ClientState::SendingResponse, PacketType::KeepAlive) => {
                let Some(body) = self.open_session_packet(&pkt) else {
                    return;
                };
                let Ok(ka) = KeepAliveBody::decode(body.as_slice()) else {
                    return;
                };
                self.client_index = ka.client_index;
                self.max_clients = ka.max_clients;
                self.state = ClientState::Connected;
                self.conn = Some(Connection::new(self.cfg.connection));
                self.last_recv = Some(now);
                debug!(client_index = ka.client_index, "connected");
                self.push_event(ClientEvent::Connected {
                    client_index: ka.client_index,
                    max_clients: ka.max_clients,
                });
            }
            (
                ClientState::Connected,
                PacketType::KeepAlive | PacketType::Payload | PacketType::Disconnect,
            ) => {
                let Some(body) = self.open_session_packet(&pkt) else {
                    return;
                };
                self.last_recv = Some(now);
                match pkt.packet_type {
                    PacketType::Disconnect => self.fail(ClientState::Disconnected),
                    PacketType::Payload => {
                        let Some(conn) = self.conn.as_mut() else {
                            return;
                        };
                        let mut budget = vn_proto::fragment::NoGlobalCap;
                        if let Err(e) =
                            conn.on_packet(now, pkt.sequence, body.as_slice(), &mut budget)
                        {
                            debug!(error = %e, "server protocol violation");
                            self.disconnect(now);
                            return;
                        }
                        self.drain_conn_events(now, from);
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    fn on_challenge_or_denied(&mut self, now: Instant, pkt: &EncryptedPacket<'_>) {
        let protocol_id = self.cfg.protocol_id;
        let (Some(token), Some(a), Some(nonce)) =
            (self.token.as_ref(), self.attempt.as_ref(), pkt.server_nonce)
        else {
            return;
        };
        let s2c = crypto::derive_connection_key(&token.server_to_client_key, &a.salt, &nonce);
        let Some(body) = open_packet(&s2c, protocol_id, pkt) else {
            return;
        };
        if pkt.packet_type == PacketType::ConnectionDenied {
            self.next_address_or(now, ClientState::Denied);
            return;
        }
        let Ok(ch) = ChallengeBody::decode(body.as_slice()) else {
            return;
        };
        let c2s = crypto::derive_connection_key(&token.client_to_server_key, &a.salt, &nonce);
        if let Some(a) = self.attempt.as_mut() {
            a.server_nonce = Some(nonce);
            a.c2s = Some(c2s);
            a.s2c = Some(s2c);
            a.challenge = Some(ch.encode());
            a.started = now;
            a.last_send = None;
        }
        self.state = ClientState::SendingResponse;
    }

    fn open_session_packet(
        &mut self,
        pkt: &EncryptedPacket<'_>,
    ) -> Option<crate::packet::OpenedBody> {
        if self.replay.already_received(pkt.sequence) {
            return None;
        }
        let s2c = self.attempt.as_ref()?.s2c.as_ref()?;
        let body = open_packet(s2c, self.cfg.protocol_id, pkt)?;
        self.replay.advance(pkt.sequence);
        Some(body)
    }

    fn drain_conn_events(&mut self, now: Instant, from: SocketAddr) {
        let ttl = self.cfg.rebind_id_ttl;
        loop {
            let Some(conn) = self.conn.as_mut() else {
                return;
            };
            let Some(e) = conn.poll_event() else {
                return;
            };
            match e {
                ConnEvent::Message { channel, data } => {
                    self.push_event(ClientEvent::Message { channel, data })
                }
                ConnEvent::Chunk {
                    chunk_type: ty,
                    body,
                } => {
                    if ty == chunk_type::TIMESYNC
                        && let Some(t) = body.get(10..14).and_then(|b| <[u8; 4]>::try_from(b).ok())
                    {
                        self.last_path_token = u32::from_le_bytes(t);
                        if self.cfg.auto_timesync_echo {
                            // S→C layout: client_time u32, server_tick u32, tick_phase u16, path_token u32.
                            let u32_at = |a: usize| {
                                body.get(a..a.saturating_add(4))
                                    .and_then(|b| <[u8; 4]>::try_from(b).ok())
                                    .map_or(0, u32::from_le_bytes)
                            };
                            let phase = body
                                .get(8..10)
                                .and_then(|b| <[u8; 2]>::try_from(b).ok())
                                .map_or(0, u16::from_le_bytes);
                            let since = self
                                .connect_started
                                .map_or(0, |t| now.saturating_duration_since(t).as_micros());
                            // Wrapping 32-bit microsecond clock (§D5 `client_time u32 µs`).
                            let client_time = (since & u128::from(u32::MAX)) as u32;
                            let _ = conn.send_chunk(
                                &Chunk::TimeSync(TimeSync::ClientToServer {
                                    client_time_us: client_time,
                                    server_tick: u32_at(4),
                                    tick_phase: phase,
                                    interp_delay: self.interp_delay,
                                    echo: self.last_path_token,
                                }),
                                false,
                            );
                        }
                    }
                    self.push_event(ClientEvent::Chunk {
                        chunk_type: ty,
                        body,
                    });
                }
                ConnEvent::Path(p) if p.kind == PathKind::Challenge => {
                    // Answer only challenges for a REBIND we issued in the last 3 s, from that address.
                    let ours = self.rebinds.iter().any(|(id, at, addr)| {
                        *id == p.rebind_id
                            && *addr == from
                            && now.saturating_duration_since(*at) < ttl
                    });
                    if !ours {
                        continue;
                    }
                    let resp = Chunk::Path(PathChunk {
                        kind: PathKind::Response,
                        rebind_id: p.rebind_id,
                        value: p.value,
                    });
                    if conn.send_chunk(&resp, false).is_ok() {
                        self.push_event(ClientEvent::ChallengeAnswered {
                            rebind_id: p.rebind_id,
                        });
                    }
                }
                ConnEvent::Path(_) => {}
                ConnEvent::Delivered(t) => self.push_event(ClientEvent::Delivered(t)),
                ConnEvent::Lost(t) => self.push_event(ClientEvent::Lost(t)),
            }
        }
    }

    // -----------------------------------------------------------------------------------------------------------
    // Tick
    // -----------------------------------------------------------------------------------------------------------

    /// Handshake retransmission, timeouts, REBIND, packet building. Call every frame (or more).
    pub fn update(&mut self, now: Instant) {
        let Some(token) = self.token.as_ref() else {
            return;
        };
        let lifetime = Duration::from_secs(
            token
                .expire_timestamp
                .saturating_sub(token.create_timestamp),
        );
        let timeout = u64::try_from(token.timeout_seconds)
            .ok()
            .map(Duration::from_secs);
        match self.state {
            ClientState::SendingRequest | ClientState::SendingResponse => {
                if self
                    .connect_started
                    .is_some_and(|s| now.saturating_duration_since(s) >= lifetime)
                {
                    self.fail(ClientState::TokenExpired);
                    return;
                }
                let stage_limit = timeout.map_or(self.cfg.next_address_after, |t| {
                    t.min(self.cfg.next_address_after)
                });
                let started = self.attempt.as_ref().map_or(now, |a| a.started);
                if now.saturating_duration_since(started) >= stage_limit {
                    let failure = if self.state == ClientState::SendingRequest {
                        ClientState::RequestTimedOut
                    } else {
                        ClientState::ResponseTimedOut
                    };
                    self.next_address_or(now, failure);
                    return;
                }
                self.send_handshake(now);
            }
            ClientState::Connected => self.update_connected(now, timeout),
            _ => {}
        }
    }

    fn send_handshake(&mut self, now: Instant) {
        let protocol_id = self.cfg.protocol_id;
        let interval = self.cfg.handshake_interval;
        let Some(to) = self.server_addr() else {
            return;
        };
        let (Some(token), Some(a)) = (self.token.as_ref(), self.attempt.as_ref()) else {
            return;
        };
        if a.last_send
            .is_some_and(|t| now.saturating_duration_since(t) < interval)
        {
            return;
        }
        let pkt = match self.state {
            ClientState::SendingRequest => Some(
                netcode::write_connection_request(
                    protocol_id,
                    token.expire_timestamp,
                    &token.nonce,
                    &token.encrypted_private,
                    &a.salt,
                )
                .to_vec(),
            ),
            ClientState::SendingResponse => {
                let (Some(c2s), Some(ch)) = (a.c2s.as_ref(), a.challenge.as_ref()) else {
                    return;
                };
                let seq = self.send_seq;
                self.send_seq = self.send_seq.wrapping_add(1);
                seal_packet(
                    c2s,
                    protocol_id,
                    PacketType::ConnectionResponse,
                    seq,
                    None,
                    ch,
                )
            }
            _ => None,
        };
        if let Some(a) = self.attempt.as_mut() {
            a.last_send = Some(now);
        }
        if let Some(p) = pkt {
            self.transmit(to, p, now);
        }
    }

    fn update_connected(&mut self, now: Instant, timeout: Option<Duration>) {
        let protocol_id = self.cfg.protocol_id;
        let Some(to) = self.server_addr() else {
            return;
        };
        let silence = self
            .last_recv
            .map_or(Duration::ZERO, |t| now.saturating_duration_since(t));
        if timeout.is_some_and(|t| silence >= t) {
            self.fail(ClientState::ConnectionTimedOut);
            return;
        }
        let mut budget = vn_proto::fragment::NoGlobalCap;
        if let Some(conn) = self.conn.as_mut()
            && conn.update(now, &mut budget).is_err()
        {
            self.disconnect(now);
            return;
        }
        // REBIND after 1 s of silence (route ticket required).
        let ttl = self.cfg.rebind_id_ttl;
        while self
            .rebinds
            .front()
            .is_some_and(|(_, at, _)| now.saturating_duration_since(*at) >= ttl)
        {
            self.rebinds.pop_front();
        }
        if silence >= self.cfg.rebind_after_silence
            && self.route_ticket.is_some()
            && self
                .last_rebind_sent
                .is_none_or(|t| now.saturating_duration_since(t) >= self.cfg.rebind_interval)
        {
            self.send_rebind(now, to);
        }
        let Some(c2s) = self.attempt.as_ref().and_then(|a| a.c2s.clone()) else {
            return;
        };
        loop {
            let seq = self.send_seq;
            let Some(conn) = self.conn.as_mut() else {
                return;
            };
            let Some(payload) = conn.poll_packet(now, seq) else {
                conn.end_flush();
                break;
            };
            self.send_seq = seq.wrapping_add(1);
            if let Some(p) =
                seal_packet(&c2s, protocol_id, PacketType::Payload, seq, None, &payload)
            {
                self.transmit(to, p, now);
            }
        }
        if self
            .last_send
            .is_none_or(|t| now.saturating_duration_since(t) >= self.cfg.keep_alive_interval)
        {
            self.send_keep_alive(now, to, &c2s);
        }
        self.drain_conn_events(now, to);
    }

    fn keep_alive_packet(&mut self, key: &Key) -> Option<(u64, Vec<u8>)> {
        let body = KeepAliveBody {
            client_index: self.client_index,
            max_clients: self.max_clients,
        }
        .encode();
        let seq = self.send_seq;
        self.send_seq = self.send_seq.wrapping_add(1);
        if let Some(conn) = self.conn.as_mut() {
            conn.note_sent_sequence(seq);
        }
        seal_packet(
            key,
            self.cfg.protocol_id,
            PacketType::KeepAlive,
            seq,
            None,
            &body,
        )
        .map(|p| (seq, p))
    }

    fn send_keep_alive(&mut self, now: Instant, to: SocketAddr, key: &Key) {
        if let Some((_, p)) = self.keep_alive_packet(key) {
            self.transmit(to, p, now);
        }
    }

    fn send_rebind(&mut self, now: Instant, to: SocketAddr) {
        let Some(ticket) = self.route_ticket else {
            return;
        };
        let Some(c2s) = self.attempt.as_ref().and_then(|a| a.c2s.clone()) else {
            return;
        };
        let Some((_, ka)) = self.keep_alive_packet(&c2s) else {
            return;
        };
        let rebind_id = self.rng.next_u64();
        let Ok(d) = vnr::write_rebind(&ticket, rebind_id, &ka) else {
            return;
        };
        self.rebinds.push_back((rebind_id, now, to));
        self.last_rebind_sent = Some(now);
        self.transmit(to, d.to_vec(), now);
        self.push_event(ClientEvent::RebindSent { rebind_id });
    }
}
