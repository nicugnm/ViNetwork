// SPDX-License-Identifier: MIT OR Apache-2.0
//! Transform maths shared by interpolation and reconciliation.

use vn_types::Vec3;

use crate::abi::{vn_quat, vn_transform, vn_vec3};

/// Unit quaternion `(x, y, z, w)` (ADR-0005 §3).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Quat {
    /// x.
    pub x: f32,
    /// y.
    pub y: f32,
    /// z.
    pub z: f32,
    /// w.
    pub w: f32,
}

impl Quat {
    /// No rotation.
    pub const IDENTITY: Quat = Quat {
        x: 0.0,
        y: 0.0,
        z: 0.0,
        w: 1.0,
    };

    /// All components finite.
    pub fn is_finite(self) -> bool {
        self.x.is_finite() && self.y.is_finite() && self.z.is_finite() && self.w.is_finite()
    }

    fn dot(self, o: Quat) -> f32 {
        self.x * o.x + self.y * o.y + self.z * o.z + self.w * o.w
    }

    /// Normalised linear interpolation along the shorter arc; falls back to `self` if the result degenerates.
    pub fn nlerp(self, o: Quat, t: f32) -> Quat {
        let o = if self.dot(o) < 0.0 {
            Quat {
                x: -o.x,
                y: -o.y,
                z: -o.z,
                w: -o.w,
            }
        } else {
            o
        };
        let q = Quat {
            x: self.x + (o.x - self.x) * t,
            y: self.y + (o.y - self.y) * t,
            z: self.z + (o.z - self.z) * t,
            w: self.w + (o.w - self.w) * t,
        };
        let n = q.dot(q).sqrt();
        if !(n.is_finite() && n > 1e-6) {
            return self;
        }
        Quat {
            x: q.x / n,
            y: q.y / n,
            z: q.z / n,
            w: q.w / n,
        }
    }
}

impl Default for Quat {
    fn default() -> Self {
        Self::IDENTITY
    }
}

/// Position, rotation and velocity of an entity.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Transform {
    /// Position (m).
    pub position: Vec3,
    /// Rotation.
    pub rotation: Quat,
    /// Velocity (m/s).
    pub velocity: Vec3,
}

impl Transform {
    /// A transform at `position`, no rotation, at rest.
    pub fn at(position: Vec3) -> Transform {
        Transform {
            position,
            ..Transform::default()
        }
    }

    /// All components finite.
    pub fn is_finite(&self) -> bool {
        self.position.is_finite() && self.rotation.is_finite() && self.velocity.is_finite()
    }
}

/// `a + b`.
pub fn add(a: Vec3, b: Vec3) -> Vec3 {
    Vec3::new(a.x + b.x, a.y + b.y, a.z + b.z)
}

/// `a − b`.
pub fn sub(a: Vec3, b: Vec3) -> Vec3 {
    Vec3::new(a.x - b.x, a.y - b.y, a.z - b.z)
}

/// `a × s`.
pub fn scale(a: Vec3, s: f32) -> Vec3 {
    Vec3::new(a.x * s, a.y * s, a.z * s)
}

/// Linear interpolation.
pub fn lerp(a: Vec3, b: Vec3, t: f32) -> Vec3 {
    add(a, scale(sub(b, a), t))
}

/// Euclidean length.
pub fn length(a: Vec3) -> f32 {
    a.distance_squared(Vec3::ZERO).sqrt()
}

impl From<vn_transform> for Transform {
    fn from(t: vn_transform) -> Self {
        Transform {
            position: Vec3::new(t.position.x, t.position.y, t.position.z),
            rotation: Quat {
                x: t.rotation.x,
                y: t.rotation.y,
                z: t.rotation.z,
                w: t.rotation.w,
            },
            velocity: Vec3::new(t.velocity.x, t.velocity.y, t.velocity.z),
        }
    }
}

impl From<Transform> for vn_transform {
    fn from(t: Transform) -> Self {
        vn_transform {
            position: vn_vec3 {
                x: t.position.x,
                y: t.position.y,
                z: t.position.z,
            },
            rotation: vn_quat {
                x: t.rotation.x,
                y: t.rotation.y,
                z: t.rotation.z,
                w: t.rotation.w,
            },
            velocity: vn_vec3 {
                x: t.velocity.x,
                y: t.velocity.y,
                z: t.velocity.z,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nlerp_takes_short_arc_and_normalises() {
        let a = Quat::IDENTITY;
        let b = Quat {
            x: 0.0,
            y: 0.0,
            z: -(0.5f32.sqrt()),
            w: -(0.5f32.sqrt()),
        }; // same rotation as +90° about z, opposite sign
        let m = a.nlerp(b, 0.5);
        let n = (m.x * m.x + m.y * m.y + m.z * m.z + m.w * m.w).sqrt();
        assert!((n - 1.0).abs() < 1e-5);
        assert!(m.w > 0.0, "short arc keeps w positive: {m:?}");
        // Degenerate input falls back.
        let z = Quat {
            x: 0.0,
            y: 0.0,
            z: 0.0,
            w: 0.0,
        };
        assert_eq!(z.nlerp(z, 0.5), z);
    }

    #[test]
    fn conversions_roundtrip() {
        let t = Transform {
            position: Vec3::new(1.0, 2.0, 3.0),
            rotation: Quat::IDENTITY,
            velocity: Vec3::new(4.0, 5.0, 6.0),
        };
        let c: vn_transform = t.into();
        assert_eq!(Transform::from(c), t);
    }
}
