// SPDX-License-Identifier: MIT OR Apache-2.0
//! Replicated component schemas and quantization (ADR-0003 §D9 leak minimisation, §D12 record sizes).
//!
//! A schema is data: the mock's `gta-class` schema (ADR-0003 §D12, a size proxy only) and every M2 script-declared
//! component are described with the same [`ComponentSchema`]. The framework knows nothing about what a field means.
//!
//! The **kinematic component** is fixed: it is what the snapshot channel carries (ADR-0002 §D5 SNAPSHOT `mask 8b`).
//! Its quantization comes from the world's data ([`KinematicQuant`]); ADR-0003 §D12 fixes only "21 bits per horizontal
//! axis = 20.97 km at 1 cm". The other widths are `[INVENTED]` defaults.

use vn_types::Vec3;

/// A value could not be quantized.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum QuantError {
    /// NaN or infinite input (contracts §5.13).
    #[error("non-finite value")]
    NonFinite,
    /// The quantizer parameters are invalid.
    #[error("invalid quantizer: {0}")]
    Invalid(&'static str),
    /// A quantized value does not fit its field.
    #[error("value {value} does not fit {bits} bits")]
    OutOfRange {
        /// The value.
        value: u32,
        /// The width.
        bits: u32,
    },
}

/// Uniform scalar quantization: `q = round((v − min) / step)`, clamped to `[0, 2^bits − 1]`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Quantizer {
    min: f32,
    step: f32,
    bits: u32,
}

impl Quantizer {
    /// Validates `step > 0`, `1 ≤ bits ≤ 32` and finite parameters.
    pub fn new(min: f32, step: f32, bits: u32) -> Result<Self, QuantError> {
        if !(min.is_finite() && step.is_finite() && step > 0.0) {
            return Err(QuantError::Invalid("min/step"));
        }
        if !(1..=32).contains(&bits) {
            return Err(QuantError::Invalid("bits"));
        }
        Ok(Self { min, step, bits })
    }
    /// A signed range `[-half_range, +half_range)` at `step`.
    pub fn symmetric(half_range: f32, step: f32, bits: u32) -> Result<Self, QuantError> {
        Self::new(-half_range, step, bits)
    }
    /// The width in bits.
    pub const fn bits(&self) -> u32 {
        self.bits
    }
    /// The largest quantized value.
    pub fn max_q(&self) -> u32 {
        if self.bits >= 32 {
            u32::MAX
        } else {
            (1u32 << self.bits).wrapping_sub(1)
        }
    }
    /// The step (resolution).
    pub const fn step(&self) -> f32 {
        self.step
    }
    /// Quantizes `v`, clamping to the representable range.
    pub fn quantize(&self, v: f32) -> Result<u32, QuantError> {
        if !v.is_finite() {
            return Err(QuantError::NonFinite);
        }
        let x = f64::from(v - self.min) / f64::from(self.step);
        let r = x.round();
        let max = f64::from(self.max_q());
        // `as` from a finite, clamped f64 is exact here.
        Ok(r.clamp(0.0, max) as u32)
    }
    /// Quantizes an angle-like value modulo the range (`2^bits` steps wrap to 0).
    pub fn quantize_wrapping(&self, v: f32) -> Result<u32, QuantError> {
        if !v.is_finite() {
            return Err(QuantError::NonFinite);
        }
        let n = f64::from(self.max_q()) + 1.0;
        let x = (f64::from(v - self.min) / f64::from(self.step))
            .round()
            .rem_euclid(n);
        // `x` is finite and in [0, n), so the cast is exact and in range.
        Ok((x as u32).min(self.max_q()))
    }
    /// The value represented by `q` (values above the range are clamped).
    pub fn dequantize(&self, q: u32) -> f32 {
        let q = q.min(self.max_q());
        (f64::from(self.min) + f64::from(q) * f64::from(self.step)) as f32
    }
}

/// Number of fields of the kinematic component (the snapshot `mask 8b`).
pub const KIN_FIELDS: usize = 8;

/// Field order of the kinematic component.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum KinField {
    /// Position east.
    Px = 0,
    /// Position north.
    Py = 1,
    /// Position up.
    Pz = 2,
    /// Velocity east (reported; drives extrapolation only, V8).
    Vx = 3,
    /// Velocity north.
    Vy = 4,
    /// Velocity up.
    Vz = 5,
    /// Heading (yaw).
    Yaw = 6,
    /// Movement flags (opaque bits defined by the adapter class).
    Flags = 7,
}

/// Quantization of the kinematic component, from world data.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct KinematicQuant {
    /// Per-field quantizers, in [`KinField`] order (Flags uses `min 0, step 1`).
    pub fields: [Quantizer; KIN_FIELDS],
    /// Signed bits of a "small delta" per field (0 = always full), ADR-0003 §D12 delta vs acked baseline.
    pub small_bits: [u32; KIN_FIELDS],
}

impl KinematicQuant {
    /// The default for a world whose playable area starts at `(origin_x, origin_y)`:
    /// x/y 21 bits at 1 cm (ADR-0003 §D12); z 20 bits at 1 cm from −1,000 m; velocity 13 bits at 0.1 m/s
    /// (±409.6 m/s); yaw 10 bits; flags 8 bits. All but x/y are `[INVENTED]`.
    pub fn standard(origin_x: f32, origin_y: f32) -> Result<Self, QuantError> {
        let yaw_bits = 10;
        let yaw_step = core::f32::consts::TAU / 1024.0;
        Ok(Self {
            fields: [
                Quantizer::new(origin_x, 0.01, 21)?,
                Quantizer::new(origin_y, 0.01, 21)?,
                Quantizer::new(-1000.0, 0.01, 20)?,
                Quantizer::symmetric(409.6, 0.1, 13)?,
                Quantizer::symmetric(409.6, 0.1, 13)?,
                Quantizer::symmetric(409.6, 0.1, 13)?,
                Quantizer::new(0.0, yaw_step, yaw_bits)?,
                Quantizer::new(0.0, 1.0, 8)?,
            ],
            small_bits: [10, 10, 8, 7, 7, 7, 6, 0],
        })
    }

    /// Quantizes a kinematic state. Yaw is wrapped into `[0, 2π)`.
    pub fn quantize(&self, k: &Kinematics) -> Result<QuantKin, QuantError> {
        let yaw = k.yaw.rem_euclid(core::f32::consts::TAU);
        let vals = [
            k.pos.x,
            k.pos.y,
            k.pos.z,
            k.vel.x,
            k.vel.y,
            k.vel.z,
            yaw,
            f32::from(k.flags),
        ];
        let mut out = [0u32; KIN_FIELDS];
        for (i, ((o, q), v)) in out
            .iter_mut()
            .zip(self.fields.iter())
            .zip(vals.iter())
            .enumerate()
        {
            *o = if i == KinField::Yaw as usize {
                q.quantize_wrapping(*v)?
            } else {
                q.quantize(*v)?
            };
        }
        Ok(QuantKin(out))
    }

    /// The state represented by `q`.
    pub fn dequantize(&self, q: &QuantKin) -> Kinematics {
        let f = |i: KinField| {
            let idx = i as usize;
            match (self.fields.get(idx), q.0.get(idx)) {
                (Some(qz), Some(v)) => qz.dequantize(*v),
                _ => 0.0,
            }
        };
        let flags = q.0.get(KinField::Flags as usize).copied().unwrap_or(0);
        Kinematics {
            pos: Vec3::new(f(KinField::Px), f(KinField::Py), f(KinField::Pz)),
            vel: Vec3::new(f(KinField::Vx), f(KinField::Vy), f(KinField::Vz)),
            yaw: f(KinField::Yaw),
            flags: u8::try_from(flags).unwrap_or(u8::MAX),
        }
    }

    /// Checks that every field of `q` fits its width (decoders call this on untrusted input).
    pub fn check(&self, q: &QuantKin) -> Result<(), QuantError> {
        for (v, qz) in q.0.iter().zip(self.fields.iter()) {
            if *v > qz.max_q() {
                return Err(QuantError::OutOfRange {
                    value: *v,
                    bits: qz.bits(),
                });
            }
        }
        Ok(())
    }
}

/// A kinematic state in world units.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Kinematics {
    /// Position (m).
    pub pos: Vec3,
    /// Reported velocity (m/s): drives extrapolation only (V8).
    pub vel: Vec3,
    /// Heading (rad).
    pub yaw: f32,
    /// Movement flags.
    pub flags: u8,
}

impl Kinematics {
    /// True if every float is finite.
    pub fn is_finite(&self) -> bool {
        self.pos.is_finite() && self.vel.is_finite() && self.yaw.is_finite()
    }
}

/// A quantized kinematic state: one `u32` per [`KinField`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct QuantKin(pub [u32; KIN_FIELDS]);

impl QuantKin {
    /// The 8-bit mask of fields that differ from `other`.
    pub fn diff_mask(&self, other: &QuantKin) -> u8 {
        let mut m = 0u8;
        for (i, (a, b)) in self.0.iter().zip(other.0.iter()).enumerate() {
            if a != b {
                m |= 1u8 << i;
            }
        }
        m
    }
}

/// Who receives a component (ADR-0003 §D9 leak minimisation: components default to `replicate=owner`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Replicate {
    /// Only the entity's simulation owner (default).
    #[default]
    Owner,
    /// Everyone with the entity at T0.
    T0,
    /// Everyone with the entity in interest.
    All,
    /// Server only.
    None,
}

/// Maximum fields per component schema. `[INVENTED]` bound.
pub const MAX_COMPONENT_FIELDS: usize = 64;
/// Maximum components per entity. `[INVENTED]` bound (the mock gta-class vehicle has ≈14).
pub const MAX_COMPONENTS: usize = 64;

/// One field of a component schema.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FieldDef {
    /// The quantizer.
    pub quant: Quantizer,
}

/// A component schema: an id, a replication policy and quantized fields.
#[derive(Debug, Clone, PartialEq)]
pub struct ComponentSchema {
    /// Component id (unique per world schema set).
    pub id: u16,
    /// Who receives it.
    pub replicate: Replicate,
    /// Whether it is dropped on a real Space change (`space-change=drop`, contracts §5.5).
    pub drop_on_space_change: bool,
    fields: Vec<FieldDef>,
}

impl ComponentSchema {
    /// Validates the field count.
    pub fn new(id: u16, replicate: Replicate, fields: Vec<FieldDef>) -> Result<Self, QuantError> {
        if fields.is_empty() || fields.len() > MAX_COMPONENT_FIELDS {
            return Err(QuantError::Invalid("field count"));
        }
        Ok(Self {
            id,
            replicate,
            drop_on_space_change: false,
            fields,
        })
    }
    /// The fields.
    pub fn fields(&self) -> &[FieldDef] {
        &self.fields
    }
    /// Checks a value against this schema (field count and widths).
    pub fn check(&self, values: &[u32]) -> Result<(), QuantError> {
        if values.len() != self.fields.len() {
            return Err(QuantError::Invalid("value count"));
        }
        for (v, f) in values.iter().zip(self.fields.iter()) {
            if *v > f.quant.max_q() {
                return Err(QuantError::OutOfRange {
                    value: *v,
                    bits: f.quant.bits(),
                });
            }
        }
        Ok(())
    }
}

/// The schema set of a world (ids unique, bounded).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct SchemaSet {
    schemas: Vec<ComponentSchema>,
}

impl SchemaSet {
    /// Validates unique ids and the bound.
    pub fn new(mut schemas: Vec<ComponentSchema>) -> Result<Self, QuantError> {
        if schemas.len() > MAX_COMPONENTS.saturating_mul(16) {
            return Err(QuantError::Invalid("schema count"));
        }
        schemas.sort_by_key(|s| s.id);
        if schemas
            .windows(2)
            .any(|w| w.first().map(|a| a.id) == w.get(1).map(|b| b.id))
        {
            return Err(QuantError::Invalid("duplicate component id"));
        }
        Ok(Self { schemas })
    }
    /// A schema by id.
    pub fn get(&self, id: u16) -> Option<&ComponentSchema> {
        self.schemas
            .binary_search_by_key(&id, |s| s.id)
            .ok()
            .and_then(|i| self.schemas.get(i))
    }
    /// All schemas, ascending by id.
    pub fn iter(&self) -> impl Iterator<Item = &ComponentSchema> {
        self.schemas.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn standard_xy_is_21_bits_at_1cm() {
        let q = KinematicQuant::standard(-10_000.0, -10_000.0).unwrap();
        let x = q.fields[0];
        assert_eq!(x.bits(), 21);
        // 2^21 cm = 20.97 km (ADR-0003 §D12).
        assert!((x.dequantize(x.max_q()) - (-10_000.0 + 20_971.51)).abs() < 0.01);
        assert_eq!(x.quantize(f32::NAN), Err(QuantError::NonFinite));
        assert_eq!(x.quantize(-20_000.0), Ok(0));
        assert_eq!(x.quantize(50_000.0), Ok(x.max_q()));
    }

    #[test]
    fn kin_round_trip_within_step() {
        let q = KinematicQuant::standard(0.0, 0.0).unwrap();
        let k = Kinematics {
            pos: Vec3::new(1234.567, 89.01, 12.34),
            vel: Vec3::new(-3.21, 70.0, 0.05),
            yaw: -1.0,
            flags: 5,
        };
        let qq = q.quantize(&k).unwrap();
        q.check(&qq).unwrap();
        let back = q.dequantize(&qq);
        assert!((back.pos.x - k.pos.x).abs() <= 0.006);
        assert!((back.vel.y - 70.0).abs() <= 0.06);
        assert!((back.yaw - (-1.0f32).rem_euclid(core::f32::consts::TAU)).abs() < 0.01);
        assert_eq!(back.flags, 5);
        let mut bad = qq;
        bad.0[7] = 300;
        assert!(q.check(&bad).is_err());
    }

    #[test]
    fn schema_set_rejects_duplicates() {
        let f = FieldDef {
            quant: Quantizer::new(0.0, 1.0, 8).unwrap(),
        };
        let a = ComponentSchema::new(1, Replicate::Owner, vec![f]).unwrap();
        assert!(SchemaSet::new(vec![a.clone(), a.clone()]).is_err());
        let set = SchemaSet::new(vec![a]).unwrap();
        assert!(set.get(1).unwrap().check(&[255]).is_ok());
        assert!(set.get(1).unwrap().check(&[256]).is_err());
        assert!(set.get(1).unwrap().check(&[1, 2]).is_err());
        assert!(ComponentSchema::new(2, Replicate::All, vec![]).is_err());
    }

    proptest! {
        #![proptest_config(ProptestConfig { rng_seed: proptest::test_runner::RngSeed::Fixed(0x7351b83d), ..ProptestConfig::default() })]
        #[test]
        fn prop_quantize_is_within_half_step(v in -1.0e4f32..1.0e4) {
            let q = Quantizer::new(-1.0e4, 0.01, 21).unwrap();
            let back = q.dequantize(q.quantize(v).unwrap());
            prop_assert!((back - v).abs() <= 0.0051 + v.abs() * 1e-6);
        }
    }
}
