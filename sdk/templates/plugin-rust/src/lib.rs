// SPDX-License-Identifier: MIT OR Apache-2.0
//! `acme-garage`: a template native plugin in Rust (non-normative, D11).
//!
//! The owner's vehicle storage behind three domain methods (`park`, `vehicles`, `take`) of `acme:garage/garage`
//! (`wit/acme-garage.wit`). Nothing database-shaped crosses the interface: no SQL, no query strings, no connection
//! handles, so a resource granted `plugin:acme-garage/garage` can do exactly these three things. The [`Driver`] is
//! where a real plugin talks to its database (any engine, credentials from `secrets/plugins/acme-garage/`); the
//! template ships [`MemoryDriver`], an in-memory mock.
//!
//! What the host already did before a method runs: checked the caller's grant, validated the arguments against the
//! WIT (`max-len`, `range`), and verified the receipt if the call carries one. What this plugin still owes:
//! - act only for the acting player: a **mutating** method only for the player of a receipt the host spent for it
//!   ([`attested_player`]: `park` and `take` declare `@vn receipt=` the parking resource's `park-request` /
//!   `take-request` events (`wit/acme-parking.wit`, a copy of that resource's schema) and `receipt-bind` the plate, so
//!   the host runs them only with the plate the player sent; without `receipt=` they would answer `no-player`); a read
//!   may use [`reading_player`], whose `ctx.player` the host sets only from a receipt it verified as evidence ("a player
//!   who sent some attested event in the last 30 s in this call chain", contracts P6 revision 4.4);
//! - answer retries with the same idempotency key once (calls are at-least-once; see [`Garage`]);
//! - never block `invoke` for long (the host's watchdog restarts a worker that stops answering).
//!
//! The bindings are generated from the WIT at build time (`build.rs`); edit `wit/acme-garage.wit` and rebuild.

/// Bindings of `acme:garage` generated from `wit/` by `build.rs`: types, the `Garage` trait and its dispatcher.
#[allow(
    dead_code,
    unused_imports,
    unused_mut,
    unused_variables,
    non_camel_case_types,
    missing_docs
)]
#[allow(
    clippy::all,
    clippy::pedantic,
    clippy::nursery,
    clippy::arithmetic_side_effects
)]
pub mod bindings {
    include!(concat!(env!("OUT_DIR"), "/acme_garage.rs"));
}

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Mutex, MutexGuard, PoisonError};

use bindings::types::{GarageError, Vehicle};
use vn_plugin_sdk::rt::{self, Ctx, Reply};

/// Vehicles one player may park [INVENTED example policy].
pub const PER_PLAYER: usize = 10;
/// Idempotency keys remembered (the oldest are forgotten first) [INVENTED example policy].
pub const IDEM_KEYS: usize = 4096;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The database the plugin talks to. Implement it over your client library; keep each method one transaction.
pub trait Driver: Send + Sync + 'static {
    /// Stores `v` for `player`.
    fn insert(&self, player: u64, v: &Vehicle) -> Result<(), GarageError>;
    /// `player`'s vehicles, plates ascending.
    fn select(&self, player: u64) -> Result<Vec<Vehicle>, GarageError>;
    /// Removes and returns `player`'s vehicle with `plate`.
    fn delete(&self, player: u64, plate: &str) -> Result<Vehicle, GarageError>;
}

/// An in-memory stand-in for a database table `garage(player, plate, model, fuel)`.
#[derive(Debug, Default)]
pub struct MemoryDriver {
    rows: Mutex<BTreeMap<u64, BTreeMap<String, Vehicle>>>,
}

impl Driver for MemoryDriver {
    fn insert(&self, player: u64, v: &Vehicle) -> Result<(), GarageError> {
        let mut rows = lock(&self.rows);
        let mine = rows.entry(player).or_default();
        if mine.contains_key(&v.plate) {
            return Err(GarageError::Duplicate);
        }
        if mine.len() >= PER_PLAYER {
            return Err(GarageError::Full);
        }
        mine.insert(v.plate.clone(), v.clone());
        Ok(())
    }

    fn select(&self, player: u64) -> Result<Vec<Vehicle>, GarageError> {
        Ok(lock(&self.rows)
            .get(&player)
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default())
    }

    fn delete(&self, player: u64, plate: &str) -> Result<Vehicle, GarageError> {
        lock(&self.rows)
            .get_mut(&player)
            .and_then(|m| m.remove(plate))
            .ok_or(GarageError::NotFound)
    }
}

/// The player a **mutating** call acts for: only the host-verified player of the receipt the call spent (`receipt=`,
/// `ctx.attested`). Never `ctx.player`: that is evidence of *some* attested event, not consent to this change (W6secu-2,
/// contracts P6 revision 4.4 "Evidence", P8).
pub fn attested_player(ctx: &Ctx) -> Option<u64> {
    ctx.attested.as_ref().map(|a| a.player)
}

/// The player a **read** acts for: the attested player, else `ctx.player`, which the host sets only from a receipt it
/// verified as evidence (never from what the caller asserted).
pub fn reading_player(ctx: &Ctx) -> Option<u64> {
    attested_player(ctx).or(ctx.player)
}

#[derive(Clone, Debug)]
enum Outcome {
    Park(Result<(), GarageError>),
    Take(Result<Vehicle, GarageError>),
}

/// An idempotency entry is scoped to the acting player and the method: a key chosen by one caller can never replay
/// another player's (or another method's) answer.
type IdemKey = (u64, &'static str, String);

#[derive(Debug, Default)]
struct Idem {
    order: VecDeque<IdemKey>,
    done: HashMap<IdemKey, Outcome>,
}

/// The `acme:garage/garage` service over a [`Driver`]: the domain rules live here, the storage in the driver.
///
/// Mutating methods hold the idempotency table's lock across look-up, write and record, so two deliveries of one
/// call (a retry racing the original) are answered once. One lock serialises every mutation: fine for a template; a
/// real plugin locks per key or lets its database dedupe (a unique `(player, method, key)` row written in the same
/// transaction as the change).
#[derive(Debug, Default)]
pub struct Garage<D> {
    db: D,
    idem: Mutex<Idem>,
}

impl<D: Driver> Garage<D> {
    /// A garage over `db`.
    pub fn new(db: D) -> Garage<D> {
        Garage {
            db,
            idem: Mutex::new(Idem::default()),
        }
    }

    /// Runs `act` once per `(player, method, key)`; a repeat gets the recorded outcome. An empty key is not deduped.
    fn once(
        &self,
        player: u64,
        method: &'static str,
        key: &str,
        act: impl FnOnce() -> Outcome,
    ) -> Outcome {
        if key.is_empty() {
            return act();
        }
        let k: IdemKey = (player, method, key.to_string());
        let mut i = lock(&self.idem);
        if let Some(o) = i.done.get(&k) {
            return o.clone();
        }
        let o = act();
        i.done.insert(k.clone(), o.clone());
        i.order.push_back(k);
        while i.order.len() > IDEM_KEYS {
            if let Some(old) = i.order.pop_front() {
                i.done.remove(&old);
            }
        }
        o
    }
}

impl<D: Driver> bindings::garage::Garage for Garage<D> {
    fn park(&self, ctx: rt::Ctx, v: Vehicle, reply: Reply<Result<(), GarageError>>) {
        let Some(player) = attested_player(&ctx) else {
            return reply.send(Err(GarageError::NoPlayer));
        };
        match self.once(player, "park", &ctx.idem, || {
            Outcome::Park(self.db.insert(player, &v))
        }) {
            Outcome::Park(r) => reply.send(r),
            Outcome::Take(_) => reply.send(Err(GarageError::Other)),
        }
    }

    fn vehicles(&self, ctx: rt::Ctx, reply: Reply<Result<Vec<Vehicle>, GarageError>>) {
        match reading_player(&ctx) {
            Some(player) => reply.send(self.db.select(player)),
            None => reply.send(Err(GarageError::NoPlayer)),
        }
    }

    fn take(&self, ctx: rt::Ctx, plate: String, reply: Reply<Result<Vehicle, GarageError>>) {
        let Some(player) = attested_player(&ctx) else {
            return reply.send(Err(GarageError::NoPlayer));
        };
        match self.once(player, "take", &ctx.idem, || {
            Outcome::Take(self.db.delete(player, &plate))
        }) {
            Outcome::Take(r) => reply.send(r),
            Outcome::Park(_) => reply.send(Err(GarageError::Other)),
        }
    }
}

vn_plugin_sdk::export_plugin! {
    id: "acme-garage",
    version: "0.1.0",
    init: |_host: &rt::Host| vec![bindings::garage::service(Garage::new(MemoryDriver::default()))],
}

#[cfg(test)]
mod tests {
    //! Calls the exported table exactly as the plugin host does (in-process or in a worker child).
    #![allow(unsafe_code)]

    use super::*;
    use std::sync::Mutex as StdMutex;
    use vn_plugin_sdk::abi::{ABI_VERSION, VnCompletion, VnHostV1, VnPluginV1, VnServiceV1};
    use vn_plugin_sdk::rt::{Status, from_bytes, to_bytes};

    static RESULTS: StdMutex<Vec<(u64, i32, Vec<u8>)>> = StdMutex::new(Vec::new());

    /// A host table with no log and no host calls.
    struct HostTable(VnHostV1);
    // SAFETY: an immutable table holding a null cookie and no callbacks.
    unsafe impl Sync for HostTable {}
    static HOST: HostTable = HostTable(VnHostV1 {
        struct_size: core::mem::size_of::<VnHostV1>() as u32,
        abi_version: ABI_VERSION,
        host: core::ptr::null_mut(),
        log: None,
        call: None,
    });

    unsafe extern "C" fn done(
        _: *mut core::ffi::c_void,
        token: u64,
        status: i32,
        data: *const u8,
        len: usize,
    ) {
        let bytes = if len == 0 {
            Vec::new()
        } else {
            // SAFETY: the plugin lends `len` bytes for the duration of the completion.
            unsafe { core::slice::from_raw_parts(data, len) }.to_vec()
        };
        RESULTS.lock().unwrap().push((token, status, bytes));
    }

    fn service() -> &'static VnServiceV1 {
        // SAFETY: a static host table, valid for the life of the process.
        let p: *const VnPluginV1 = unsafe { vn_plugin_query_v1(ABI_VERSION, &raw const HOST.0) };
        assert!(!p.is_null());
        // SAFETY: the table is static for the plugin's lifetime; it has exactly one service.
        unsafe {
            assert_eq!((*p).service_count, 1);
            &**(*p).services
        }
    }

    fn call(token: u64, func: u32, ctx: &Ctx, args: &[u8]) -> (i32, Vec<u8>) {
        let svc = service();
        let st = ctx.with_raw(|raw| {
            // SAFETY: the plugin's dispatcher with arguments valid for the call.
            unsafe {
                (svc.invoke.unwrap())(
                    svc.this,
                    func,
                    raw,
                    args.as_ptr(),
                    args.len(),
                    VnCompletion {
                        host: core::ptr::null_mut(),
                        token,
                        complete: Some(done),
                    },
                )
            }
        });
        assert_eq!(st, 0);
        let mut r = RESULTS.lock().unwrap();
        let i = r
            .iter()
            .position(|(t, _, _)| *t == token)
            .expect("completed");
        let (_, s, b) = r.remove(i);
        (s, b)
    }

    /// A call the host verified: the player of a spent receipt (`ctx.attested`) and the evidence player.
    fn ctx(player: u64, idem: &str) -> Ctx {
        Ctx {
            player: Some(player),
            attested: Some(rt::Attested {
                player,
                event_type: "acme:garage-ui/types.garage-op".into(),
                event: Vec::new(),
            }),
            idem: idem.into(),
            call_id: idem.into(),
            ..Ctx::default()
        }
    }

    fn car(plate: &str) -> Vehicle {
        Vehicle {
            plate: plate.into(),
            model: 7,
            fuel: 500,
        }
    }

    #[test]
    fn park_list_take_through_the_exported_table() {
        use bindings::garage::{FN_PARK, FN_TAKE, FN_VEHICLES};
        let (s, b) = call(1, FN_PARK, &ctx(42, "k1"), &to_bytes(&car("AB12")).unwrap());
        assert_eq!(s, Status::OK.0);
        assert_eq!(from_bytes::<Result<(), GarageError>>(&b).unwrap(), Ok(()));
        // A retry with the same key is answered once, not parked twice (and not a duplicate error).
        let (_, b) = call(2, FN_PARK, &ctx(42, "k1"), &to_bytes(&car("AB12")).unwrap());
        assert_eq!(from_bytes::<Result<(), GarageError>>(&b).unwrap(), Ok(()));
        let (_, b) = call(3, FN_PARK, &ctx(42, "k2"), &to_bytes(&car("AB12")).unwrap());
        assert_eq!(
            from_bytes::<Result<(), GarageError>>(&b).unwrap(),
            Err(GarageError::Duplicate)
        );
        // Another player sees nothing of player 42's garage.
        let (_, b) = call(4, FN_VEHICLES, &ctx(7, ""), &[]);
        assert_eq!(
            from_bytes::<Result<Vec<Vehicle>, GarageError>>(&b).unwrap(),
            Ok(vec![])
        );
        let (_, b) = call(5, FN_VEHICLES, &ctx(42, ""), &[]);
        assert_eq!(
            from_bytes::<Result<Vec<Vehicle>, GarageError>>(&b).unwrap(),
            Ok(vec![car("AB12")])
        );
        // Another player reusing player 42's key does not replay 42's answer: keys are scoped per player.
        let (_, b) = call(6, FN_PARK, &ctx(7, "k1"), &to_bytes(&car("ZZ99")).unwrap());
        assert_eq!(from_bytes::<Result<(), GarageError>>(&b).unwrap(), Ok(()));
        let (_, b) = call(7, FN_VEHICLES, &ctx(7, ""), &[]);
        assert_eq!(
            from_bytes::<Result<Vec<Vehicle>, GarageError>>(&b).unwrap(),
            Ok(vec![car("ZZ99")])
        );
        let (_, b) = call(
            8,
            FN_TAKE,
            &ctx(42, "k3"),
            &to_bytes(&"AB12".to_string()).unwrap(),
        );
        assert_eq!(
            from_bytes::<Result<Vehicle, GarageError>>(&b).unwrap(),
            Ok(car("AB12"))
        );
        // A retried take answers the vehicle again instead of NotFound.
        let (_, b) = call(
            9,
            FN_TAKE,
            &ctx(42, "k3"),
            &to_bytes(&"AB12".to_string()).unwrap(),
        );
        assert_eq!(
            from_bytes::<Result<Vehicle, GarageError>>(&b).unwrap(),
            Ok(car("AB12"))
        );
        let (_, b) = call(
            10,
            FN_TAKE,
            &ctx(42, "k4"),
            &to_bytes(&"AB12".to_string()).unwrap(),
        );
        assert_eq!(
            from_bytes::<Result<Vehicle, GarageError>>(&b).unwrap(),
            Err(GarageError::NotFound)
        );
        // No acting player, no access.
        let (_, b) = call(11, FN_VEHICLES, &Ctx::default(), &[]);
        assert_eq!(
            from_bytes::<Result<Vec<Vehicle>, GarageError>>(&b).unwrap(),
            Err(GarageError::NoPlayer)
        );
    }

    /// R0-3 / W6secu-2: a mutating method never acts for `ctx.player` alone (evidence of some attested event, not of
    /// this change); only `ctx.attested` (a receipt the host spent for a `receipt=` function) lets it act. Before the
    /// fix `acting_player` fell back to `ctx.player`, and a forged envelope reached here as another player.
    #[test]
    fn mutating_methods_act_only_for_the_attested_player() {
        use bindings::garage::{FN_PARK, FN_TAKE, FN_VEHICLES};
        let evidence_only = Ctx {
            player: Some(77),
            idem: "e1".into(),
            call_id: "e1".into(),
            ..Ctx::default()
        };
        let (_, b) = call(
            20,
            FN_PARK,
            &evidence_only,
            &to_bytes(&car("EV01")).unwrap(),
        );
        assert_eq!(
            from_bytes::<Result<(), GarageError>>(&b).unwrap(),
            Err(GarageError::NoPlayer)
        );
        let (_, b) = call(
            21,
            FN_TAKE,
            &evidence_only,
            &to_bytes(&"EV01".to_string()).unwrap(),
        );
        assert_eq!(
            from_bytes::<Result<Vehicle, GarageError>>(&b).unwrap(),
            Err(GarageError::NoPlayer)
        );
        // A read may use the host-verified evidence player.
        let (_, b) = call(22, FN_VEHICLES, &evidence_only, &[]);
        assert_eq!(
            from_bytes::<Result<Vec<Vehicle>, GarageError>>(&b).unwrap(),
            Ok(vec![])
        );
    }

    #[test]
    fn malformed_arguments_are_refused_by_the_generated_decoder() {
        let svc = service();
        let c = ctx(1, "");
        let st = c.with_raw(|raw| {
            // SAFETY: as in `call`; the plugin must refuse and must not complete.
            unsafe {
                (svc.invoke.unwrap())(
                    svc.this,
                    bindings::garage::FN_PARK,
                    raw,
                    [9u8, 0, 0].as_ptr(),
                    3,
                    VnCompletion {
                        host: core::ptr::null_mut(),
                        token: 99,
                        complete: Some(done),
                    },
                )
            }
        });
        assert_eq!(st, Status::INVALID.0);
        assert!(RESULTS.lock().unwrap().iter().all(|(t, _, _)| *t != 99));
    }

    #[test]
    fn the_garage_fills_up() {
        let g = Garage::new(MemoryDriver::default());
        for n in 0..PER_PLAYER {
            g.db.insert(5, &car(&format!("P{n}"))).unwrap();
        }
        assert_eq!(g.db.insert(5, &car("X")), Err(GarageError::Full));
    }
}
