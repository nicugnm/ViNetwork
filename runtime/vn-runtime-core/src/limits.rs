// SPDX-License-Identifier: MIT OR Apache-2.0
//! Every cap the runtime enforces, in one place. Numbers the contracts give cite their section; numbers we chose are
//! `[INVENTED]` and kept here so a contracts change edits one file.

use core::time::Duration;

/// Maximum size of a `vn-resource.toml` (`[INVENTED]`).
pub const MANIFEST_MAX_BYTES: usize = 64 * 1024;
/// Maximum `[`/`{` nesting in a manifest, checked by a linear pre-pass before TOML parsing (`[INVENTED]`, FZ-21).
pub const MANIFEST_MAX_NESTING: usize = 16;
/// Maximum declared dependencies (`[INVENTED]`).
pub const MAX_DEPENDENCIES: usize = 64;
/// Maximum requested capabilities (`[INVENTED]`).
pub const MAX_CAPABILITIES: usize = 128;
/// Maximum `[sides.service.<name>]` tables (`[INVENTED]`).
pub const MAX_SERVICES: usize = 16;
/// Maximum `[config]` entries (`[INVENTED]`).
pub const MAX_CONFIG_ENTRIES: usize = 64;
/// Maximum `[sides.sim] areas` (`[INVENTED]`).
pub const MAX_AREAS: usize = 64;
/// Maximum `http` destinations (`[INVENTED]`).
pub const MAX_HTTP_DESTINATIONS: usize = 32;
/// Maximum length of a module path inside a bundle (`[INVENTED]`).
pub const MODULE_PATH_MAX_BYTES: usize = 256;
/// Maximum length of short manifest strings (description, publisher, names) (`[INVENTED]`).
pub const SHORT_TEXT_MAX_BYTES: usize = 256;

/// Source ingestion (contracts §5.17): ≤1 MB per module.
pub const MODULE_MAX_BYTES: usize = 1024 * 1024;
/// Source ingestion (contracts §5.17): ≤16 MB per bundle.
pub const BUNDLE_MAX_BYTES: usize = 16 * 1024 * 1024;
/// Source ingestion (contracts §5.17): nesting ≤200, by a linear pre-pass.
pub const SOURCE_MAX_NESTING: usize = 200;
/// Source ingestion (contracts §5.17): client compile ≤2 s per bundle.
pub const CLIENT_COMPILE_MAX: Duration = Duration::from_secs(2);
/// Maximum modules per bundle (`[INVENTED]`).
pub const MAX_MODULES: usize = 4096;

/// Marshalling (ADR-0001 I0, ADR-0006 §8): depth ≤64.
pub const MARSHAL_MAX_DEPTH: usize = 64;
/// Marshalling (ADR-0006 §8): ≤65,536 elements per value.
pub const MARSHAL_MAX_ELEMENTS: usize = 65_536;
/// Marshalling (ADR-0006 §8): ≤16 MB per value.
pub const MARSHAL_MAX_BYTES: usize = 16 * 1024 * 1024;

/// `resource.beforeReload` returns ≤64 KB (contracts §5.5).
pub const BEFORE_RELOAD_MAX_BYTES: usize = 64 * 1024;
/// Net events are queued ≤500 ms during a dev reload (contracts §5.6).
pub const RELOAD_EVENT_HOLD: Duration = Duration::from_millis(500);
/// Maximum events held for one resource during a switch (`[INVENTED]`).
pub const RELOAD_EVENT_HOLD_MAX: usize = 4096;
/// Rolling switch: mixed versions ≤30 s (contracts §5.6).
pub const ROLLING_WINDOW: Duration = Duration::from_secs(30);

/// P9 KV: keys ≤256 B (contracts §5.3).
pub const KV_KEY_MAX_BYTES: usize = 256;
/// P9 KV: values ≤16 KB (contracts §5.3).
pub const KV_VALUE_MAX_BYTES: usize = 16 * 1024;
/// P9 KV: ≤200 writes/s per resource (contracts §5.3, `[INVENTED]` there).
pub const KV_WRITES_PER_S: u32 = 200;
/// P9 KV: 2 s burst (contracts §5.3).
pub const KV_BURST_S: u32 = 2;
/// P9 KV: maximum page size of `kv.list` (`[INVENTED]`).
pub const KV_LIST_MAX_LIMIT: u32 = 1000;

/// P5: a scene has ≤64 members (ADR-0004 §d.3).
pub const LINK_MAX_MEMBERS: usize = 64;
/// P5: a scene lives ≤2 h (ADR-0004 §d.3).
pub const LINK_MAX_TTL: Duration = Duration::from_secs(2 * 3600);
/// P4: maximum lease TTL a script may ask for (`[INVENTED]`).
pub const LEASE_MAX_TTL: Duration = Duration::from_secs(24 * 3600);

/// P7: HTTP bodies ≤1 MB (ADR-0004 §h).
pub const HTTP_BODY_MAX_BYTES: usize = 1024 * 1024;
/// P7: maximum request headers (`[INVENTED]`).
pub const HTTP_MAX_HEADERS: usize = 32;
/// P7: maximum URL length (`[INVENTED]`).
pub const HTTP_URL_MAX_BYTES: usize = 2048;

/// Resource and plugin service calls: 20 s deadline (contracts §5.2).
pub const SERVICE_DEADLINE: Duration = Duration::from_secs(20);
/// P3 dedupe retention ≥24 h (contracts §5.3).
pub const DEDUPE_RETENTION: Duration = Duration::from_secs(24 * 3600);

/// SR7: named entity timers carry ≤256 B of payload (ADR-0004 §c).
pub const ENTITY_TIMER_PAYLOAD_MAX: usize = 256;
/// Named entity timers per (entity, resource) (`[INVENTED]`).
pub const ENTITY_TIMERS_PER_OWNER: usize = 16;
/// Shortest entity-timer period (`[INVENTED]`: one tick).
pub const ENTITY_TIMER_MIN_PERIOD: Duration = Duration::from_millis(33);
/// Maximum frequency of `timers.tick(hz, fn)` (`[INVENTED]`: the 30 Hz sim tick).
pub const TICK_TIMER_MAX_HZ: u32 = 30;

/// Contracts §5.10: 3 kills in 60 s suspend the resource on that node.
pub const KILLS_TO_SUSPEND: usize = 3;
/// Contracts §5.10: the kill window.
pub const KILL_WINDOW: Duration = Duration::from_secs(60);
/// ADR-0004 SR11 "repeats suspend the resource": 3 taint restarts in 60 s (`[INVENTED]`, mirrors the kill rule).
pub const RESTARTS_TO_SUSPEND: usize = 3;

/// Consent-gated client capabilities: ≤30 days per (world, resource, capability) (ADR-0004 §h, `[INVENTED]` there).
pub const CONSENT_MAX_AGE: Duration = Duration::from_secs(30 * 24 * 3600);

/// Script log lines are truncated to this length (`[INVENTED]`).
pub const LOG_LINE_MAX_BYTES: usize = 1024;
/// Script error and log messages carried in [`crate::VnError`] (`[INVENTED]`).
pub const ERROR_MESSAGE_MAX_BYTES: usize = 512;
