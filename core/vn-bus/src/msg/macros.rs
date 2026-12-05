// SPDX-License-Identifier: MIT OR Apache-2.0
//! Declarative helpers for the catalogue: one place declares a type's fields, wire order, size cap, version and
//! authorization rule.

/// A struct whose wire form is its fields in declaration order (each field's own canonical codec).
macro_rules! wire_struct {
    (
        $(#[$m:meta])*
        pub struct $name:ident { $( $(#[$fm:meta])* pub $f:ident : $t:ty ),* $(,)? }
    ) => {
        $(#[$m])*
        #[derive(Debug, Clone, PartialEq)]
        pub struct $name { $( $(#[$fm])* pub $f: $t, )* }

        impl vn_types::Encode for $name {
            #[allow(unused_variables)]
            fn encode(&self, w: &mut vn_types::Writer) -> Result<(), vn_types::EncodeError> {
                $( vn_types::Encode::encode(&self.$f, w)?; )*
                Ok(())
            }
        }

        impl<'de> vn_types::Decode<'de> for $name {
            #[allow(unused_variables)]
            fn decode(r: &mut vn_types::Reader<'de>) -> Result<Self, vn_types::DecodeError> {
                Ok(Self { $( $f: <$t as vn_types::Decode<'de>>::decode(r)?, )* })
            }
        }
    };
}

/// Implements [`vn_types::Versioned`], [`crate::authz::Routed`] and (for requests) [`crate::msg::Request`].
///
/// Every catalogue type is at schema version 1 except those declared `Name v2(decode_v1) { .. }` (today
/// `HeartbeatAck`, ADR-0012). There was no version 0, so the N−1 window of B1 is empty until a type's first bump;
/// that bump MUST add an explicit decoder for version 1 and a test for it.
macro_rules! bus_message {
    (
        $name:ident {
            ty: $ty:literal,
            max: $max:expr,
            plane: $plane:ident,
            kind: $kind:ident $(($resp:ty))?,
            from: $from:expr,
            to: $to:expr,
            lease: $lease:ident,
            stream: $stream:ident,
            monotonic: $mono:literal,
            delivery: $deliv:ident,
            clause: $clause:literal $(, addressed: $addr:ident)? $(,)?
        }
    ) => {
        impl vn_types::Versioned for $name {
            const TYPE: vn_types::MessageType = vn_types::MessageType::new($ty);
            const VERSION: vn_types::SchemaVersion = vn_types::SchemaVersion::new(1);
            const MAX_ENCODED_LEN: usize = $max;
            fn decode_body(
                version: vn_types::SchemaVersion,
                r: &mut vn_types::Reader<'_>,
            ) -> Result<Self, vn_types::DecodeError> {
                if version != <Self as vn_types::Versioned>::VERSION {
                    return Err(vn_types::DecodeError::UnsupportedVersion {
                        ty: $ty,
                        got: version.get(),
                        current: 1,
                    });
                }
                <Self as vn_types::Decode<'_>>::decode(r)
            }
        }

        impl $crate::authz::Routed for $name {
            const RULE: $crate::authz::Rule = $crate::authz::Rule {
                ty: vn_types::MessageType::new($ty),
                name: stringify!($name),
                plane: $crate::authz::Plane::$plane,
                kind: bus_message!(@kind $kind $($resp)?),
                senders: $from,
                receivers: $to,
                lease: bus_message!(@lease $lease),
                stream: $crate::authz::StreamClass::$stream,
                monotonic: $mono,
                delivery: $crate::authz::Delivery::$deliv,
                clause: $clause,
                addressed: bus_message!(@addr $($addr)?),
            };
        }

        bus_message!(@request $name $kind $($resp)?);
    };
    // A type at schema version 2: version-2 bodies are its fields in order, version-1 bodies go to `$v1` (B1: readers
    // accept N and N−1; the bump's explicit decoder for version 1).
    (
        $name:ident v2($v1:path) {
            ty: $ty:literal,
            max: $max:expr,
            plane: $plane:ident,
            kind: $kind:ident $(($resp:ty))?,
            from: $from:expr,
            to: $to:expr,
            lease: $lease:ident,
            stream: $stream:ident,
            monotonic: $mono:literal,
            delivery: $deliv:ident,
            clause: $clause:literal $(, addressed: $addr:ident)? $(,)?
        }
    ) => {
        impl vn_types::Versioned for $name {
            const TYPE: vn_types::MessageType = vn_types::MessageType::new($ty);
            const VERSION: vn_types::SchemaVersion = vn_types::SchemaVersion::new(2);
            const MAX_ENCODED_LEN: usize = $max;
            fn decode_body(
                version: vn_types::SchemaVersion,
                r: &mut vn_types::Reader<'_>,
            ) -> Result<Self, vn_types::DecodeError> {
                match version.get() {
                    2 => <Self as vn_types::Decode<'_>>::decode(r),
                    1 => $v1(r),
                    got => Err(vn_types::DecodeError::UnsupportedVersion {
                        ty: $ty,
                        got,
                        current: 2,
                    }),
                }
            }
        }

        impl $crate::authz::Routed for $name {
            const RULE: $crate::authz::Rule = $crate::authz::Rule {
                ty: vn_types::MessageType::new($ty),
                name: stringify!($name),
                plane: $crate::authz::Plane::$plane,
                kind: bus_message!(@kind $kind $($resp)?),
                senders: $from,
                receivers: $to,
                lease: bus_message!(@lease $lease),
                stream: $crate::authz::StreamClass::$stream,
                monotonic: $mono,
                delivery: $crate::authz::Delivery::$deliv,
                clause: $clause,
                addressed: bus_message!(@addr $($addr)?),
            };
        }

        bus_message!(@request $name $kind $($resp)?);
    };
    // A type at schema version 2 with **no** version-1 reader: the authority clean break of ADR-0003 revision 4.2
    // (a stated exception to B1's N−1 rule, valid until the first release; brief §0). Version 1 is refused with
    // `UnsupportedVersion`, never misread.
    (
        $name:ident v2 breaking { $($body:tt)* }
    ) => {
        bus_message!(@breaking 2, $name { $($body)* });
    };
    // The same at schema version 3 (a second clean break before the first release: `AuthorityAnswer`, ADR-0003 rev 4.2
    // §3.4, whose interim version 2 was never released). Versions 1 and 2 are refused.
    (
        $name:ident v3 breaking { $($body:tt)* }
    ) => {
        bus_message!(@breaking 3, $name { $($body)* });
    };
    (
        @breaking $ver:literal, $name:ident {
            ty: $ty:literal,
            max: $max:expr,
            plane: $plane:ident,
            kind: $kind:ident $(($resp:ty))?,
            from: $from:expr,
            to: $to:expr,
            lease: $lease:ident,
            stream: $stream:ident,
            monotonic: $mono:literal,
            delivery: $deliv:ident,
            clause: $clause:literal $(, addressed: $addr:ident)? $(,)?
        }
    ) => {
        impl vn_types::Versioned for $name {
            const TYPE: vn_types::MessageType = vn_types::MessageType::new($ty);
            const VERSION: vn_types::SchemaVersion = vn_types::SchemaVersion::new($ver);
            const MAX_ENCODED_LEN: usize = $max;
            fn decode_body(
                version: vn_types::SchemaVersion,
                r: &mut vn_types::Reader<'_>,
            ) -> Result<Self, vn_types::DecodeError> {
                if version != <Self as vn_types::Versioned>::VERSION {
                    return Err(vn_types::DecodeError::UnsupportedVersion {
                        ty: $ty,
                        got: version.get(),
                        current: $ver,
                    });
                }
                <Self as vn_types::Decode<'_>>::decode(r)
            }
        }

        impl $crate::authz::Routed for $name {
            const RULE: $crate::authz::Rule = $crate::authz::Rule {
                ty: vn_types::MessageType::new($ty),
                name: stringify!($name),
                plane: $crate::authz::Plane::$plane,
                kind: bus_message!(@kind $kind $($resp)?),
                senders: $from,
                receivers: $to,
                lease: bus_message!(@lease $lease),
                stream: $crate::authz::StreamClass::$stream,
                monotonic: $mono,
                delivery: $crate::authz::Delivery::$deliv,
                clause: $clause,
                addressed: bus_message!(@addr $($addr)?),
            };
        }

        bus_message!(@request $name $kind $($resp)?);
    };
    // A body whose schema (and `Versioned` impl) lives in `vn-repl` (wave-2 reconciliation: one definition).
    // Only the rule is declared here; the type id is checked against the foreign `Versioned::TYPE` at compile time.
    (
        foreign $name:ident {
            ty: $ty:literal,
            plane: $plane:ident,
            kind: $kind:ident $(($resp:ty))?,
            from: $from:expr,
            to: $to:expr,
            lease: $lease:ident,
            stream: $stream:ident,
            monotonic: $mono:literal,
            delivery: $deliv:ident,
            clause: $clause:literal $(, addressed: $addr:ident)? $(,)?
        }
    ) => {
        const _: () = assert!(
            <$name as vn_types::Versioned>::TYPE.get() == $ty,
            concat!("type id of ", stringify!($name), " differs from its vn-repl schema")
        );

        impl $crate::authz::Routed for $name {
            const RULE: $crate::authz::Rule = $crate::authz::Rule {
                ty: vn_types::MessageType::new($ty),
                name: stringify!($name),
                plane: $crate::authz::Plane::$plane,
                kind: bus_message!(@kind $kind $($resp)?),
                senders: $from,
                receivers: $to,
                lease: bus_message!(@lease $lease),
                stream: $crate::authz::StreamClass::$stream,
                monotonic: $mono,
                delivery: $crate::authz::Delivery::$deliv,
                clause: $clause,
                addressed: bus_message!(@addr $($addr)?),
            };
        }

        bus_message!(@request $name $kind $($resp)?);
    };
    (@kind oneway) => { $crate::authz::Kind::Oneway };
    (@kind response) => { $crate::authz::Kind::Response };
    (@kind request $resp:ty) => {
        $crate::authz::Kind::Request { response: <$resp as vn_types::Versioned>::TYPE }
    };
    (@lease none) => { $crate::authz::LeaseRule::None };
    (@addr) => { false };
    (@addr none) => { false };
    (@addr required) => { true };
    (@lease required) => { $crate::authz::LeaseRule::Required };
    (@request $name:ident oneway) => {};
    (@request $name:ident response) => {};
    (@request $name:ident request $resp:ty) => {
        impl $crate::msg::Request for $name {
            type Response = $resp;
        }
    };
}

/// A `u8`-tagged enum of unit variants with a strict decoder.
macro_rules! wire_enum_u8 {
    (
        $(#[$m:meta])*
        pub enum $name:ident { $( $(#[$vm:meta])* $v:ident = $n:literal ),* $(,)? }
    ) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum $name { $( $(#[$vm])* $v, )* }

        impl $name {
            /// Every variant.
            pub const ALL: &'static [$name] = &[ $( $name::$v, )* ];
            /// The wire value.
            pub const fn to_u8(self) -> u8 {
                match self { $( $name::$v => $n, )* }
            }
            /// From the wire value.
            pub const fn from_u8(v: u8) -> Option<Self> {
                match v { $( $n => Some($name::$v), )* _ => None }
            }
        }

        impl vn_types::Encode for $name {
            fn encode(&self, w: &mut vn_types::Writer) -> Result<(), vn_types::EncodeError> {
                w.write_u8(self.to_u8())
            }
        }

        impl<'de> vn_types::Decode<'de> for $name {
            fn decode(r: &mut vn_types::Reader<'de>) -> Result<Self, vn_types::DecodeError> {
                Self::from_u8(r.read_u8()?).ok_or(vn_types::DecodeError::InvalidValue {
                    what: stringify!($name),
                })
            }
        }
    };
}
