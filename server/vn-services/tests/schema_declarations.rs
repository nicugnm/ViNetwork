// SPDX-License-Identifier: MIT OR Apache-2.0
//! `schema.json` (the bundle's IR fragment, ADR-0006 rev 4.2 §11) as the source of script-service declarations, and
//! argument validation of every service call before its turn (runtime-architect ruling, wave 5: "all service-call
//! arguments are validated before the turn and `receipt-bind`").
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::Path;

use std::time::{Duration, Instant};
use vn_runtime_core::manifest::Manifest;
use vn_runtime_core::{Value, wire};

use vn_services::script::{
    ResourcePolicy, ScriptConfig, ScriptPlacement, ScriptServices, declarations_from_schema,
    validate_call_args,
};
use vn_services::{
    CallId, CallerContext, CallerKind, PartitionId, PartitionLease, ServiceCall, ServiceError,
    ServiceName, Submitted, partition_of,
};
use vn_types::{LeaseEpoch, NodeId, ResourceId, Role, WorldId};

const MANIFEST: &str = r#"
[resource]
name = "test-prim"
version = "0.1.0"
api = "0.2"
schema = "schema.wit"
[sides.service.vault]
entry = "vault.luau"
placement = "singleton"
[sides.service.shops]
entry = "shops.luau"
placement = "keyed"
key = "string"
[sides.service.shared]
entry = "shared.luau"
placement = "singleton"
[sides.service.wallets]
entry = "wallets.luau"
placement = "keyed"
key = "string"
"#;

const WIT: &str = r#"
package test:prim@0.1.0;

interface types {
  /// @vn net-event dir=client->sim rate=4/s burst=8 max-bytes=32 attest audience=service:test-prim/vault
  record deposit {
    /// @vn max-len=8
    item: string,
  }
}

/// @vn service placement=singleton
interface vault {
  record put-req {
    /// @vn max-len=8
    item: string,
  }

  /// @vn open
  enum vault-error {
    other,
  }

  /// @vn mutating callers=self-sim receipt=test:prim/types.deposit receipt-bind(req.item = item)
  put: async func(req: put-req) -> result<string, vault-error>;

  /// @vn mutating fenced callers=self-sim
  /// @vn param=n range=0..100
  collect: async func(n: u8) -> result<string, vault-error>;

  /// Multi-word names (R0-4: one spelling on the script wire).
  record transfer-req {
    /// @vn max-len=8
    to-account: string,
    /// @vn range=0..9
    max-count: u8,
  }

  /// @vn mutating callers=self-sim
  /// @vn param=to-account max-len=8
  transfer: async func(to-account: string, req: transfer-req) -> result<string, vault-error>;
}

/// @vn service placement=keyed key=shop-id
interface shops {
  /// @vn max-len=32
  type shop-id = string;

  /// @vn open
  enum shop-error {
    other,
  }

  /// @vn callers=any-resource
  /// @vn param=count range=1..10
  restock: async func(shop: shop-id, count: u8) -> result<_, shop-error>;
}

/// @vn service placement=singleton
interface shared {
  /// @vn callers=dependents
  dep-only: async func();

  /// @vn callers=granted
  granted-only: async func();
}

/// One activation per player; a deposit receipt spends only in its own player's activation.
/// @vn service placement=keyed key=player-id
interface wallets {
  use vn:types/core@0.2.0.{player-id};

  record put-req {
    /// @vn max-len=8
    item: string,
  }

  /// @vn mutating callers=self-sim receipt=test:prim/types.deposit receipt-bind($key = $player, req.item = item)
  put: async func(req: put-req);
}
"#;

fn schema_json() -> Vec<u8> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sdk/api");
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("schema.wit"), WIT).unwrap();
    let loaded = vn_idl::load_dirs(&[(&root, "api", true), (dir.path(), "res", false)]).unwrap();
    let file = vn_idl::schema_file(&loaded.api, "test:prim").unwrap();
    file.to_json().unwrap().into_bytes()
}

fn args(fields: &[(&str, Value)]) -> Vec<u8> {
    wire::encode_value(
        &Value::record(fields.iter().map(|(k, v)| (*k, v.clone()))),
        64 * 1024,
    )
    .unwrap()
}

#[test]
fn schema_json_declares_methods_placement_acls_receipts_and_fences() {
    let manifest = Manifest::parse(MANIFEST).unwrap();
    let (decls, schema) = declarations_from_schema(&manifest, &schema_json(), 16).unwrap();
    assert_eq!(decls.len(), 4);
    let vault = decls.iter().find(|d| d.service == "vault").unwrap();
    assert_eq!(vault.placement, ScriptPlacement::Singleton);
    assert_eq!(vault.partitions, 1);
    assert_eq!(vault.audience(), "service:test-prim/vault");
    let put = vault.method("put").unwrap();
    assert!(put.mutating && !put.fenced);
    assert_eq!(put.receipt.as_deref(), Some("test:prim/types.deposit"));
    assert_eq!(put.binds.len(), 1);
    assert!(put.callers.allows(CallerKind::Sim));
    assert!(!put.callers.allows(CallerKind::Service) && !put.callers.allows(CallerKind::Client));
    assert!(
        put.resources.own
            && !put.resources.any
            && !put.resources.dependents
            && !put.resources.granted,
        "self-sim: the declaring resource only"
    );
    assert_eq!(put.args_path.as_deref(), Some("test:prim/vault#put"));
    let collect = vault.method("collect").unwrap();
    assert!(collect.fenced && collect.mutating && collect.receipt.is_none());
    let shops = decls.iter().find(|d| d.service == "shops").unwrap();
    assert_eq!(shops.placement, ScriptPlacement::Keyed);
    assert_eq!(shops.partitions, 16);
    let restock = shops.method("restock").unwrap();
    assert!(restock.resources.any);
    assert!(restock.callers.allows(CallerKind::Service));
    assert_eq!(schema.package, "test:prim");

    // A manifest service missing from schema.json, or a schema service missing from the manifest, is refused.
    let fewer = Manifest::parse(&MANIFEST.replace(
        "[sides.service.shops]\nentry = \"shops.luau\"\nplacement = \"keyed\"\nkey = \"string\"\n",
        "",
    ))
    .unwrap();
    assert!(declarations_from_schema(&fewer, &schema_json(), 16).is_err());
    let more = Manifest::parse(&format!(
        "{MANIFEST}[sides.service.ghost]\nentry = \"ghost.luau\"\nplacement = \"singleton\"\n"
    ))
    .unwrap();
    assert!(declarations_from_schema(&more, &schema_json(), 16).is_err());
    // Not a schema.json at all.
    assert!(declarations_from_schema(&manifest, b"{\"version\": 1}", 16).is_err());
}

#[test]
fn every_call_argument_is_validated_against_the_methods_idl_types() {
    let manifest = Manifest::parse(MANIFEST).unwrap();
    let (_decls, schema) = declarations_from_schema(&manifest, &schema_json(), 16).unwrap();
    let put = "test:prim/vault#put";
    let ok = args(&[("req", Value::record([("item", Value::str("apple"))]))]);
    assert!(validate_call_args(&schema, put, &ok, false).is_ok());
    // Over `max-len=8`, a wrong type, a missing field, an unknown argument, undecodable bytes: refused.
    for bad in [
        args(&[(
            "req",
            Value::record([("item", Value::str("much-too-long"))]),
        )]),
        args(&[("req", Value::Number(7.0))]),
        args(&[("req", Value::record([("nope", Value::str("x"))]))]),
        args(&[
            ("req", Value::record([("item", Value::str("apple"))])),
            ("extra", Value::Number(1.0)),
        ]),
        vec![0xFF, 0x00],
    ] {
        assert!(
            validate_call_args(&schema, put, &bad, false).is_err(),
            "{bad:?}"
        );
    }
    // `param=n range=0..100` on an integer parameter.
    let collect = "test:prim/vault#collect";
    assert!(
        validate_call_args(&schema, collect, &args(&[("n", Value::Number(3.0))]), false).is_ok()
    );
    for bad in [
        args(&[("n", Value::Number(101.0))]),
        args(&[("n", Value::Number(1.5))]),
        args(&[("n", Value::Number(-1.0))]),
    ] {
        assert!(validate_call_args(&schema, collect, &bad, false).is_err());
    }
    // An unknown function path is refused.
    assert!(validate_call_args(&schema, "test:prim/vault#nope", &ok, false).is_err());
    // The error the host answers is not retryable (a retry with the same arguments would fail again).
    assert!(!ServiceError::InvalidArguments.retryable());
}

/// R0-4 (W6secu-7, ADR-0006 revision 4.3 §8): the script wire has one spelling, the camelCase of the WIT name, at
/// every depth. Before the fix `{toAccount, "to-account"}` validated the first while the handler received both, and
/// `"to-account"` alone passed; now both are `invalid-arguments`, a nested WIT spelling too, and what the handler gets
/// is the validated value re-encoded.
#[test]
fn only_the_camel_case_spelling_passes_and_the_handler_gets_the_validated_value() {
    let manifest = Manifest::parse(MANIFEST).unwrap();
    let (_decls, schema) = declarations_from_schema(&manifest, &schema_json(), 16).unwrap();
    let transfer = "test:prim/vault#transfer";
    let req =
        |to: &str, max: &str| Value::record([(to, Value::str("bob")), (max, Value::Number(3.0))]);
    let ok = args(&[
        ("toAccount", Value::str("bob")),
        ("req", req("toAccount", "maxCount")),
    ]);
    let canonical = validate_call_args(&schema, transfer, &ok, false).unwrap();
    assert_eq!(
        wire::decode_value(&canonical).unwrap(),
        wire::decode_value(&ok).unwrap(),
        "the handler gets the validated value"
    );
    for (why, bad) in [
        (
            "both spellings of one parameter",
            args(&[
                ("toAccount", Value::str("bob")),
                ("to-account", Value::str("mallory")),
                ("req", req("toAccount", "maxCount")),
            ]),
        ),
        (
            "the WIT spelling alone",
            args(&[
                ("to-account", Value::str("bob")),
                ("req", req("toAccount", "maxCount")),
            ]),
        ),
        (
            "a nested record field in WIT spelling",
            args(&[
                ("toAccount", Value::str("bob")),
                ("req", req("toAccount", "max-count")),
            ]),
        ),
    ] {
        assert!(
            validate_call_args(&schema, transfer, &bad, false).is_err(),
            "{why}"
        );
    }
}

/// R1 routed item 1: keyed `receipt=` methods must bind `$key` (ADR-0006 rev 4.2); before the fix in
/// `vn_runtime_core::receipt::parse_binds` every such service was refused at registration.
#[test]
fn keyed_services_with_key_and_player_binds_are_declared() {
    let manifest = Manifest::parse(MANIFEST).unwrap();
    let (decls, _) = declarations_from_schema(&manifest, &schema_json(), 16).unwrap();
    let wallets = decls.iter().find(|d| d.service == "wallets").unwrap();
    assert_eq!(wallets.placement, ScriptPlacement::Keyed);
    let put = wallets.method("put").unwrap();
    assert_eq!(put.binds.len(), 2);
    assert_eq!(put.binds[0].arg, vec!["$key".to_owned()]);
    assert_eq!(put.binds[0].field, vec!["$player".to_owned()]);
}

struct Policy {
    deps: Vec<(&'static str, &'static str)>,
    grants: Vec<(&'static str, &'static str)>,
}

impl ResourcePolicy for Policy {
    fn depends_on(&self, caller: &ResourceId, callee: &ResourceId) -> bool {
        self.deps
            .iter()
            .any(|(a, b)| caller.as_str() == *a && callee.as_str() == *b)
    }
    fn granted(
        &self,
        caller: &ResourceId,
        callee: &ResourceId,
        service: &str,
        method: &str,
    ) -> bool {
        let cap = format!("svc:{}.{service}/{method}", callee.as_str());
        self.grants
            .iter()
            .any(|(a, c)| caller.as_str() == *a && *c == cap)
    }
}

fn submit_from(host: &mut ScriptServices, resource: &str, method: &str, n: u64) -> Submitted {
    let service = ServiceName::new("test-prim/shared").unwrap();
    host.submit(
        ServiceCall {
            call_id: CallId::v7(1_800_000_000_000 + n, [n as u8; 10]),
            service: service.clone(),
            method: method.into(),
            key: Vec::new(),
            args: Vec::new(),
            caller: CallerContext {
                kind: CallerKind::Sim,
                node: NodeId::new(9),
                resource: Some(resource.into()),
                player: None,
                session: None,
                entity: None,
                space: None,
            },
            partition: partition_of(&service, &[], 1),
            lease_epoch: LeaseEpoch::new(3),
            deadline: Instant::now() + Duration::from_secs(20),
            fence: None,
            receipt: None,
            attempt: 0,
            idem: None,
        },
        Instant::now(),
    )
}

/// R1 routed item 2: `callers=dependents` admits only resources that declare a dependency on the service's resource,
/// and `callers=granted` only resources granted `svc:<resource>.<service>/<method>`. Before the fix both were treated
/// as "any resource".
#[test]
fn dependents_and_granted_callers_are_checked_against_dependencies_and_grants() {
    let manifest = Manifest::parse(MANIFEST).unwrap();
    let (decls, schema) = declarations_from_schema(&manifest, &schema_json(), 16).unwrap();
    let shared = decls
        .iter()
        .find(|d| d.service == "shared")
        .unwrap()
        .clone();
    assert!(shared.method("dep-only").unwrap().resources.dependents);
    assert!(!shared.method("dep-only").unwrap().resources.any);
    assert!(shared.method("granted-only").unwrap().resources.granted);
    let mut host = ScriptServices::new(ScriptConfig::new(NodeId::new(5), WorldId::new(1), [0; 32]));
    host.set_schema(ResourceId::new("test-prim").unwrap(), schema);
    let name = host.register(shared).unwrap();
    host.on_grant(
        &PartitionLease {
            service: name,
            partition: PartitionId(0),
            holder: NodeId::new(5),
            lease_epoch: LeaseEpoch::new(3),
        },
        Role::CellManager,
        Instant::now(),
    )
    .unwrap();
    host.on_heartbeat_ack(Instant::now());
    let refused = |s: Submitted| matches!(s, Submitted::Done(Err(ServiceError::CallerNotAllowed)));
    // Without a policy: nobody qualifies as a dependent or a grantee (fail closed).
    assert!(refused(submit_from(&mut host, "acme-a", "dep-only", 1)));
    assert!(refused(submit_from(&mut host, "acme-a", "granted-only", 2)));
    host.set_resource_policy(std::rc::Rc::new(Policy {
        deps: vec![("acme-dep", "test-prim")],
        grants: vec![("acme-granted", "svc:test-prim.shared/granted-only")],
    }));
    // An undeclared dependent and an ungranted caller are refused; the declared and the granted one pass the ACL.
    assert!(refused(submit_from(&mut host, "acme-a", "dep-only", 3)));
    assert!(refused(submit_from(
        &mut host,
        "acme-granted",
        "dep-only",
        4
    )));
    assert!(matches!(
        submit_from(&mut host, "acme-dep", "dep-only", 5),
        Submitted::Queued
    ));
    assert!(refused(submit_from(&mut host, "acme-a", "granted-only", 6)));
    assert!(refused(submit_from(
        &mut host,
        "acme-dep",
        "granted-only",
        7
    )));
    assert!(matches!(
        submit_from(&mut host, "acme-granted", "granted-only", 8),
        Submitted::Queued
    ));
}
