# vn-types

Shared vocabulary types every ViNetwork crate depends on:

- ids with validated constructors (contracts §2.5): `EntityId`, `PlayerId`, `SessionId`, `SpaceId`, `WireEntityId`
  (all `1 ≤ id < 2^53`), `NodeId`, `RegionId`, `LayerGroupId`, `LayerIndex`, `AuthSpaceId`, `CellId`, `InteriorId`,
  `WorldId`, `ClientSlot`, `ResourceId`/`ResourceRef`, and EntityId block allocation (`EntityIdBlock`);
- epochs and fencing tokens with ordering helpers (contracts §2.6, A3, P4);
- `Tick` (30 Hz), `TickSpan`, `WireTick`, `UnixMillis`;
- roles and trust domains (contracts §3.1);
- a versioned, bounded, panic-free binary codec (`codec`) used by `vn-proto` and `vn-bus` (B1, ADR-0001 §4 I0).

Owner: server-engineer (specs: network-architect). Everything here is untrusted-input safe: decoders return errors,
lengths are bounded, nesting depth is capped at 64.
