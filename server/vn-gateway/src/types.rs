// SPDX-License-Identifier: MIT OR Apache-2.0
//! Small shared types: the transport handle and channels (`vn-net`/`vn-proto`, ADR-0002 rev 4 §D6), the gateway's
//! channel policy, 2-D bounds.

use vn_types::Vec3;

pub use vn_net::ClientId;
pub use vn_proto::ChannelId;

/// True if a client may send on `ch` (§D6 directions; §5.11 "no client BULK"). Stricter than the wire table: the
/// gateway accepts no client STATE either (replicated state flows S→C only at M1).
pub fn client_may_send(ch: ChannelId) -> bool {
    matches!(
        ch,
        ChannelId::Control
            | ChannelId::Events
            | ChannelId::OwnerInput
            | ChannelId::ChatUi
            | ChannelId::Claims
    )
}

/// True for reliable channels (the 16 KB per-message cap applies, §5.11).
pub fn reliable(ch: ChannelId) -> bool {
    ch.spec().delivery.is_reliable()
}

/// An axis-aligned rectangle in the horizontal plane (metres): Cell bounds as gateways use them for interest and
/// the A3 bounds check. Height is ignored (Cells are k-d leaves over the map, ADR-0003 §D4).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Aabb2 {
    /// West edge.
    pub min_x: f32,
    /// South edge.
    pub min_y: f32,
    /// East edge.
    pub max_x: f32,
    /// North edge.
    pub max_y: f32,
}

impl Aabb2 {
    /// A rectangle; `None` unless finite with min ≤ max.
    pub fn new(min_x: f32, min_y: f32, max_x: f32, max_y: f32) -> Option<Self> {
        let all_finite = [min_x, min_y, max_x, max_y].iter().all(|v| v.is_finite());
        (all_finite && min_x <= max_x && min_y <= max_y).then_some(Self {
            min_x,
            min_y,
            max_x,
            max_y,
        })
    }

    /// True if `p` (x, y) lies inside or on the edge.
    pub fn contains(&self, p: Vec3) -> bool {
        p.x >= self.min_x && p.x <= self.max_x && p.y >= self.min_y && p.y <= self.max_y
    }

    /// The rectangle grown by `m` metres on every side.
    pub fn dilate(&self, m: f32) -> Self {
        Self {
            min_x: self.min_x - m,
            min_y: self.min_y - m,
            max_x: self.max_x + m,
            max_y: self.max_y + m,
        }
    }

    /// True if the circle around `c` with radius `r` touches the rectangle.
    pub fn intersects_circle(&self, c: Vec3, r: f32) -> bool {
        let dx = (self.min_x - c.x).max(0.0).max(c.x - self.max_x);
        let dy = (self.min_y - c.y).max(0.0).max(c.y - self.max_y);
        dx * dx + dy * dy <= r * r
    }
}

/// Horizontal distance.
pub fn dist_xy(a: Vec3, b: Vec3) -> f32 {
    a.distance_squared_xy(b).sqrt()
}

/// Speed (|v|) of a vector.
pub fn speed(v: Vec3) -> f32 {
    v.distance_squared(Vec3::ZERO).sqrt()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_policy() {
        assert!(!client_may_send(ChannelId::Bulk));
        assert!(!client_may_send(ChannelId::Snapshot));
        assert!(!client_may_send(ChannelId::State));
        assert!(client_may_send(ChannelId::Events));
        assert!(reliable(ChannelId::Events) && !reliable(ChannelId::OwnerInput));
        assert!(!reliable(ChannelId::Snapshot));
    }

    #[test]
    fn aabb() {
        let b = Aabb2::new(0.0, 0.0, 100.0, 50.0).unwrap();
        assert!(b.contains(Vec3::new(100.0, 50.0, 3.0)));
        assert!(!b.contains(Vec3::new(100.1, 0.0, 0.0)));
        assert!(b.dilate(1.0).contains(Vec3::new(100.5, -0.5, 0.0)));
        assert!(b.intersects_circle(Vec3::new(110.0, 25.0, 0.0), 10.0));
        assert!(!b.intersects_circle(Vec3::new(110.0, 60.0, 0.0), 10.0));
        assert!(Aabb2::new(1.0, 0.0, 0.0, 1.0).is_none());
        assert!(Aabb2::new(f32::NAN, 0.0, 1.0, 1.0).is_none());
    }
}
