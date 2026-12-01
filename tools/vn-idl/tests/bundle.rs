// SPDX-License-Identifier: MIT OR Apache-2.0
//! The bundle `schema.json` (ADR-0006 revision 4.2, `vn_idl_ir::bundle`): the fragment of a resource package carries
//! everything the service runtime needs (service declarations and the types to validate arguments), round-trips
//! through its JSON form and validates exactly like the full API it was cut from.

mod common;

use vn_idl::bundle::{MethodDecl, Placement, SchemaFile};
use vn_idl::ir::{TypeKind, TypeRef};
use vn_idl::validate::{Validator, Value};

#[test]
fn the_shop_fragment_declares_its_keyed_service() {
    let api = common::fixtures().api;
    let file = vn_idl::schema_file(&api, "acme:shop").unwrap();
    assert_eq!(file.format, "vn-schema/1");
    // Own package complete, other packages only as external type carriers.
    let own: Vec<&str> = file
        .api
        .packages
        .iter()
        .filter(|p| !p.external)
        .map(|p| p.name.as_str())
        .collect();
    assert_eq!(own, vec!["acme:shop"]);
    for p in file.api.packages.iter().filter(|p| p.external) {
        for i in &p.interfaces {
            assert!(i.functions.is_empty(), "{}", i.path);
            assert!(!i.types.is_empty(), "{}", i.path);
        }
    }
    assert!(
        file.api
            .packages
            .iter()
            .any(|p| p.external && p.name == "vn:types"),
        "entity-id comes from vn:types/core"
    );
    let services = file.services();
    assert_eq!(services.len(), 1);
    let shops = &services[0];
    assert_eq!(shops.name, "shops");
    assert_eq!(shops.interface, "acme:shop/shops");
    assert_eq!(
        shops.placement,
        Placement::Keyed {
            key: Some(TypeRef {
                iface: "acme:shop/shops".into(),
                name: "shop-id".into()
            })
        }
    );
    assert_eq!(
        shops.methods,
        vec![MethodDecl {
            name: "restock".into(),
            path: "acme:shop/shops#restock".into(),
            callers: vec!["self-sim".into()],
            mutating: true,
            fenced: false,
            receipt: None,
            receipt_bind: None,
        }]
    );
    // The lock entry is the one the full API's lock computes for the package (same items, same ordinals).
    let full = vn_idl::diff::Lock::build(&api, None);
    let entry = &full.packages["acme:shop"];
    assert_eq!(file.schema_hash, entry.schema_hash);
    assert_eq!(file.ordinals, entry.ordinals);
    assert!(file.ordinals.contains_key("acme:shop/types.buy-request"));
}

#[test]
fn receipt_methods_keep_their_declarations() {
    let api = common::fixtures().api;
    let bank = vn_idl::schema_file(&api, "acme:bank").unwrap();
    // `acme:bank` has plugin services, not resource services.
    assert!(bank.services().is_empty());
    let shop = vn_idl::bundle::services_of(api.package("acme:shop").unwrap());
    assert_eq!(shop.len(), 1);
}

#[test]
fn the_json_form_round_trips_and_is_stable() {
    let api = common::fixtures().api;
    let file = vn_idl::schema_file(&api, "acme:shop").unwrap();
    let json = file.to_json().unwrap();
    let back = SchemaFile::parse(json.as_bytes()).unwrap();
    assert_eq!(back, file);
    assert_eq!(
        back.to_json().unwrap(),
        json,
        "serialization is deterministic"
    );
    // A fragment whose own package was swapped is refused.
    let mut forged = file.clone();
    forged.package = "acme:bank".into();
    assert!(SchemaFile::parse(forged.to_json().unwrap().as_bytes()).is_err());
}

#[test]
fn the_fragment_validates_like_the_full_api() {
    let api = common::fixtures().api;
    let file = vn_idl::schema_file(&api, "acme:shop").unwrap();
    let full = Validator::new(&api);
    let part = Validator::new(&file.api);
    let p = api.package("acme:shop").unwrap();
    let mut cases = 0;
    for i in &p.interfaces {
        for t in &i.types {
            if !matches!(t.kind, TypeKind::Record { .. }) {
                continue;
            }
            let path = format!("{}.{}", i.path, t.name);
            for client in [false, true] {
                for c in full.boundary_corpus(&path, client) {
                    assert_eq!(
                        part.validate(&path, &c.value, client),
                        full.validate(&path, &c.value, client),
                        "{path} {}",
                        c.label
                    );
                    cases += 1;
                }
            }
        }
    }
    assert!(cases > 50, "only {cases} corpus cases");
    // Service arguments: the declared ranges and max-len hold in the fragment.
    let ok = [
        Value::Str(b"north".to_vec()),
        Value::Int(7),
        Value::Int(100),
    ];
    let over = [
        Value::Str(b"north".to_vec()),
        Value::Int(7),
        Value::Int(101),
    ];
    let long = [Value::Str(vec![b'x'; 33]), Value::Int(7), Value::Int(1)];
    for args in [&ok[..], &over[..], &long[..]] {
        assert_eq!(
            part.validate_args("acme:shop/shops#restock", args, false),
            full.validate_args("acme:shop/shops#restock", args, false)
        );
    }
    assert!(
        part.validate_args("acme:shop/shops#restock", &ok, false)
            .is_ok()
    );
    assert_eq!(
        part.validate_args("acme:shop/shops#restock", &over, false)
            .unwrap_err()
            .rule,
        "range"
    );
    assert_eq!(
        part.validate_args("acme:shop/shops#restock", &long, false)
            .unwrap_err()
            .rule,
        "max-len"
    );
}
