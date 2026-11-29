// SPDX-License-Identifier: MIT OR Apache-2.0
//! The fixed v1 channel table (ADR-0002 rev 4 §D6) and the inbound per-client limits (contracts §5.11).
//!
//! Scripts never see channel ids; they map onto EVENTS and BULK. Limits are asymmetric on purpose: the gateway
//! accepts at most 16 KB per reliable client message and no client BULK, while the client accepts BULK up to
//! 256 KB from the server.

use crate::error::ProtoError;

/// Who sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// Client to server (the gateway's inbound direction).
    ClientToServer,
    /// Server to client.
    ServerToClient,
}

impl Direction {
    /// The opposite direction.
    pub const fn reverse(self) -> Self {
        match self {
            Direction::ClientToServer => Direction::ServerToClient,
            Direction::ServerToClient => Direction::ClientToServer,
        }
    }
}

/// Delivery semantics of a channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Delivery {
    /// Reliable, delivered in send order.
    ReliableOrdered,
    /// Reliable, delivered as soon as complete, deduplicated.
    ReliableUnordered,
    /// Unreliable; newer replaces older (`UNREL_SEQ`, OWNER, INPUT).
    UnreliableSequenced,
    /// Unreliable snapshots (SNAPSHOT/PROXY chunks), delta against acked baselines; never fragmented.
    Snapshot,
}

impl Delivery {
    /// True for the two reliable kinds.
    pub const fn is_reliable(self) -> bool {
        matches!(
            self,
            Delivery::ReliableOrdered | Delivery::ReliableUnordered
        )
    }
}

/// A channel of the v1 table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum ChannelId {
    /// 0: CONTROL, reliable ordered, always served.
    Control = 0,
    /// 1: STATE, reliable unordered (replicated state records, rich entity state).
    State = 1,
    /// 2: EVENTS, reliable ordered (script net events).
    Events = 2,
    /// 3: SNAPSHOT, unreliable, S→C.
    Snapshot = 3,
    /// 4: OWNER/INPUT, unreliable sequenced, C→S.
    OwnerInput = 4,
    /// 5: BULK, reliable ordered, fragmented, ≤ 256 KB, S→C only.
    Bulk = 5,
    /// 6: CHAT/UI, reliable ordered (transport only; chat systems are owner code).
    ChatUi = 6,
    /// 7: CLAIMS, reliable unordered, C→S.
    Claims = 7,
}

/// Number of channels in v1.
pub const CHANNEL_COUNT: usize = 8;

impl ChannelId {
    /// All channels by id.
    pub const ALL: [ChannelId; CHANNEL_COUNT] = [
        ChannelId::Control,
        ChannelId::State,
        ChannelId::Events,
        ChannelId::Snapshot,
        ChannelId::OwnerInput,
        ChannelId::Bulk,
        ChannelId::ChatUi,
        ChannelId::Claims,
    ];

    /// Send fill order (§D6): CONTROL → CLAIMS (and TIMESYNC) → STATE → SNAPSHOT → EVENTS → CHAT → BULK.
    /// OWNER/INPUT (priority 1, C→S) goes with CLAIMS.
    pub const FILL_ORDER: [ChannelId; CHANNEL_COUNT] = [
        ChannelId::Control,
        ChannelId::Claims,
        ChannelId::OwnerInput,
        ChannelId::State,
        ChannelId::Snapshot,
        ChannelId::Events,
        ChannelId::ChatUi,
        ChannelId::Bulk,
    ];

    /// Parses a channel id (0..8).
    pub const fn from_u8(v: u8) -> Result<Self, ProtoError> {
        Ok(match v {
            0 => ChannelId::Control,
            1 => ChannelId::State,
            2 => ChannelId::Events,
            3 => ChannelId::Snapshot,
            4 => ChannelId::OwnerInput,
            5 => ChannelId::Bulk,
            6 => ChannelId::ChatUi,
            7 => ChannelId::Claims,
            other => return Err(ProtoError::BadChannel(other)),
        })
    }

    /// Index into per-channel arrays.
    pub const fn index(self) -> usize {
        self as usize
    }

    /// The channel's table row.
    pub const fn spec(self) -> &'static ChannelSpec {
        match self {
            ChannelId::Control => &CHANNELS[0],
            ChannelId::State => &CHANNELS[1],
            ChannelId::Events => &CHANNELS[2],
            ChannelId::Snapshot => &CHANNELS[3],
            ChannelId::OwnerInput => &CHANNELS[4],
            ChannelId::Bulk => &CHANNELS[5],
            ChannelId::ChatUi => &CHANNELS[6],
            ChannelId::Claims => &CHANNELS[7],
        }
    }
}

/// Which directions may use a channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Allowed {
    /// Both directions.
    Both,
    /// Server to client only.
    ServerToClient,
    /// Client to server only.
    ClientToServer,
}

impl Allowed {
    /// True when `dir` may send on the channel.
    pub const fn permits(self, dir: Direction) -> bool {
        match self {
            Allowed::Both => true,
            Allowed::ServerToClient => matches!(dir, Direction::ServerToClient),
            Allowed::ClientToServer => matches!(dir, Direction::ClientToServer),
        }
    }
}

/// One row of the §D6 table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChannelSpec {
    /// Channel id.
    pub id: ChannelId,
    /// Name in the table.
    pub name: &'static str,
    /// Delivery semantics.
    pub delivery: Delivery,
    /// Permitted directions.
    pub allowed: Allowed,
    /// Priority (1 = highest).
    pub priority: u8,
    /// Share of the frame budget in percent: a cap (`≤`) or, for SNAPSHOT, a reservation (`≥`). CONTROL is always
    /// served (100); BULK takes the leftover (0).
    pub budget_percent: u8,
    /// Largest message accepted **from the client** (contracts §5.11: reliable ≤ 16 KB, no client BULK).
    pub max_message_c2s: usize,
    /// Largest message accepted **from the server** (BULK ≤ 256 KB; others 64 KB [INVENTED]).
    pub max_message_s2c: usize,
}

impl ChannelSpec {
    /// Largest message a receiver accepts when the sender is `dir`.
    pub const fn max_message(&self, dir: Direction) -> usize {
        match dir {
            Direction::ClientToServer => self.max_message_c2s,
            Direction::ServerToClient => self.max_message_s2c,
        }
    }
}

/// Reliable client message cap (§5.11).
pub const MAX_CLIENT_RELIABLE_MESSAGE: usize = 16 * 1024;
/// BULK message cap, S→C (§D6).
pub const MAX_BULK_MESSAGE: usize = 256 * 1024;
/// Reliable server message cap outside BULK [INVENTED].
pub const MAX_SERVER_RELIABLE_MESSAGE: usize = 64 * 1024;
/// Unreliable messages must fit one packet; this is the largest body after VNP and chunk framing.
pub const MAX_UNRELIABLE_MESSAGE: usize = 1150;

/// The v1 channel table (ADR-0002 rev 4 §D6).
pub const CHANNELS: [ChannelSpec; CHANNEL_COUNT] = [
    ChannelSpec {
        id: ChannelId::Control,
        name: "CONTROL",
        delivery: Delivery::ReliableOrdered,
        allowed: Allowed::Both,
        priority: 1,
        budget_percent: 100,
        max_message_c2s: MAX_CLIENT_RELIABLE_MESSAGE,
        max_message_s2c: MAX_SERVER_RELIABLE_MESSAGE,
    },
    ChannelSpec {
        id: ChannelId::State,
        name: "STATE",
        delivery: Delivery::ReliableUnordered,
        allowed: Allowed::Both,
        priority: 2,
        budget_percent: 20,
        max_message_c2s: MAX_CLIENT_RELIABLE_MESSAGE,
        max_message_s2c: MAX_SERVER_RELIABLE_MESSAGE,
    },
    ChannelSpec {
        id: ChannelId::Events,
        name: "EVENTS",
        delivery: Delivery::ReliableOrdered,
        allowed: Allowed::Both,
        priority: 3,
        budget_percent: 15,
        max_message_c2s: MAX_CLIENT_RELIABLE_MESSAGE,
        max_message_s2c: MAX_SERVER_RELIABLE_MESSAGE,
    },
    ChannelSpec {
        id: ChannelId::Snapshot,
        name: "SNAPSHOT",
        delivery: Delivery::Snapshot,
        allowed: Allowed::ServerToClient,
        priority: 2,
        budget_percent: 55,
        max_message_c2s: 0,
        max_message_s2c: MAX_UNRELIABLE_MESSAGE,
    },
    ChannelSpec {
        id: ChannelId::OwnerInput,
        name: "OWNER/INPUT",
        delivery: Delivery::UnreliableSequenced,
        allowed: Allowed::ClientToServer,
        priority: 1,
        budget_percent: 0,
        max_message_c2s: MAX_UNRELIABLE_MESSAGE,
        max_message_s2c: 0,
    },
    ChannelSpec {
        id: ChannelId::Bulk,
        name: "BULK",
        delivery: Delivery::ReliableOrdered,
        allowed: Allowed::ServerToClient,
        priority: 5,
        budget_percent: 0,
        max_message_c2s: 0,
        max_message_s2c: MAX_BULK_MESSAGE,
    },
    ChannelSpec {
        id: ChannelId::ChatUi,
        name: "CHAT/UI",
        delivery: Delivery::ReliableOrdered,
        allowed: Allowed::Both,
        priority: 4,
        budget_percent: 5,
        max_message_c2s: MAX_CLIENT_RELIABLE_MESSAGE,
        max_message_s2c: MAX_SERVER_RELIABLE_MESSAGE,
    },
    ChannelSpec {
        id: ChannelId::Claims,
        name: "CLAIMS",
        delivery: Delivery::ReliableUnordered,
        allowed: Allowed::ClientToServer,
        priority: 1,
        budget_percent: 0,
        max_message_c2s: MAX_CLIENT_RELIABLE_MESSAGE,
        max_message_s2c: 0,
    },
];

/// Inbound reliability limits for one direction (contracts §5.11, ADR-0002 §D6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InboundLimits {
    /// Bytes of reliable data buffered (reorder + reassembly) per connection before the receiver drops new data.
    pub max_in_flight_bytes: usize,
    /// Concurrent reassemblies per channel.
    pub max_reassemblies_per_channel: usize,
    /// Reassembly timeout in milliseconds.
    pub reassembly_timeout_ms: u64,
    /// Reliable reorder window in messages.
    pub reorder_window: u16,
}

impl InboundLimits {
    /// The gateway's limits for client input (§5.11): 64 KB in flight, 2 reassemblies, 2 s, window 64.
    pub const SERVER: InboundLimits = InboundLimits {
        max_in_flight_bytes: 64 * 1024,
        max_reassemblies_per_channel: 2,
        reassembly_timeout_ms: 2000,
        reorder_window: 64,
    };
    /// The client's limits for server input: room for one BULK message plus the other channels; the timeout
    /// covers a 256 KB BULK at the 8 KB/s budget floor (≈ 32 s) with margin [INVENTED].
    pub const CLIENT: InboundLimits = InboundLimits {
        max_in_flight_bytes: MAX_BULK_MESSAGE + 4 * MAX_SERVER_RELIABLE_MESSAGE,
        max_reassemblies_per_channel: 2,
        reassembly_timeout_ms: 60_000,
        reorder_window: 256,
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_indexed_by_id() {
        for (i, spec) in CHANNELS.iter().enumerate() {
            assert_eq!(spec.id.index(), i);
            assert_eq!(ChannelId::from_u8(i as u8).unwrap(), spec.id);
            assert_eq!(spec.id.spec(), spec);
        }
        assert!(ChannelId::from_u8(8).is_err());
    }

    #[test]
    fn asymmetric_limits() {
        assert_eq!(
            ChannelId::Bulk
                .spec()
                .max_message(Direction::ClientToServer),
            0
        );
        assert_eq!(
            ChannelId::Bulk
                .spec()
                .max_message(Direction::ServerToClient),
            256 * 1024
        );
        for c in ChannelId::ALL {
            let s = c.spec();
            if s.delivery.is_reliable() && s.allowed.permits(Direction::ClientToServer) {
                assert!(s.max_message_c2s <= 16 * 1024);
            }
        }
        assert!(
            !ChannelId::Claims
                .spec()
                .allowed
                .permits(Direction::ServerToClient)
        );
    }

    #[test]
    fn fill_order_is_a_permutation() {
        let mut ids: Vec<u8> = ChannelId::FILL_ORDER.iter().map(|c| *c as u8).collect();
        ids.sort_unstable();
        assert_eq!(ids, (0..8).collect::<Vec<u8>>());
    }
}
