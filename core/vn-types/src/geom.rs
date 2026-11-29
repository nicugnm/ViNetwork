// SPDX-License-Identifier: MIT OR Apache-2.0
//! Minimal shared geometry: a world position (metres, f32).
//!
//! Positions cross the bus (Spawn/Ghost bounds checks, contracts A3) and the client wire, so they are finite by
//! construction when decoded (contracts §5.13). Map geometry (Region polygons, Cell bounds) lives in `vn-spatial`.

use crate::codec::{Decode, DecodeError, Encode, EncodeError, Reader, Writer};

/// A coordinate was NaN or infinite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("non-finite coordinate")]
pub struct NonFiniteError;

/// A world position or vector in metres. Decoding refuses non-finite components.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Vec3 {
    /// East (m).
    pub x: f32,
    /// North (m).
    pub y: f32,
    /// Up (m).
    pub z: f32,
}

impl Vec3 {
    /// The origin.
    pub const ZERO: Vec3 = Vec3 {
        x: 0.0,
        y: 0.0,
        z: 0.0,
    };

    /// A vector from components (unchecked; see [`Vec3::try_finite`]).
    pub const fn new(x: f32, y: f32, z: f32) -> Self {
        Self { x, y, z }
    }
    /// A vector whose components are all finite.
    pub fn try_finite(x: f32, y: f32, z: f32) -> Result<Self, NonFiniteError> {
        let v = Self { x, y, z };
        if v.is_finite() {
            Ok(v)
        } else {
            Err(NonFiniteError)
        }
    }
    /// True if every component is finite.
    pub fn is_finite(self) -> bool {
        self.x.is_finite() && self.y.is_finite() && self.z.is_finite()
    }
    /// Squared Euclidean distance (avoids a square root in range checks).
    pub fn distance_squared(self, other: Vec3) -> f32 {
        let dx = self.x - other.x;
        let dy = self.y - other.y;
        let dz = self.z - other.z;
        dx * dx + dy * dy + dz * dz
    }
    /// Squared distance in the horizontal plane (x, y).
    pub fn distance_squared_xy(self, other: Vec3) -> f32 {
        let dx = self.x - other.x;
        let dy = self.y - other.y;
        dx * dx + dy * dy
    }
}

impl Encode for Vec3 {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.write_f32_finite(self.x)?;
        w.write_f32_finite(self.y)?;
        w.write_f32_finite(self.z)
    }
}
impl<'de> Decode<'de> for Vec3 {
    fn decode(r: &mut Reader<'de>) -> Result<Self, DecodeError> {
        Ok(Self {
            x: r.read_f32_finite()?,
            y: r.read_f32_finite()?,
            z: r.read_f32_finite()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{decode_exact, encode_to_vec};

    #[test]
    fn finite_only() {
        assert!(Vec3::try_finite(1.0, f32::NAN, 0.0).is_err());
        let v = Vec3::try_finite(1.0, 2.0, 3.0).unwrap();
        assert_eq!(v.distance_squared(Vec3::ZERO), 14.0);
        assert_eq!(v.distance_squared_xy(Vec3::ZERO), 5.0);
        assert_eq!(decode_exact::<Vec3>(&encode_to_vec(&v, 12).unwrap()), Ok(v));
        let mut bad = encode_to_vec(&v, 12).unwrap();
        bad[4..8].copy_from_slice(&f32::INFINITY.to_le_bytes());
        assert_eq!(decode_exact::<Vec3>(&bad), Err(DecodeError::NonFinite));
        assert!(encode_to_vec(&Vec3::new(f32::NAN, 0.0, 0.0), 12).is_err());
    }
}
