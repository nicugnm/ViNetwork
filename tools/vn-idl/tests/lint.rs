// SPDX-License-Identifier: MIT OR Apache-2.0
//! The lint gate (ADR-0006 §2): one failing case per rule, for every `@vn` tag of the profile
//! (range, max-len, finite, entity-id, receipt-bind, fenced, server-only, exclusive-with,
//! provenance, spatial, function-level capability, ...), plus the passing fixtures.

mod common;

/// A resource package `t:t` (`sdk/api` as dependency) with `body` inside `interface i { ... }`.
fn res(body: &str) -> String {
    format!(
        "package t:t@1.0.0;\ninterface i {{\n  use vn:types/core@0.2.0.{{entity-id, player-id, lease}};\n{body}\n}}\n"
    )
}

fn expect(what: &str, text: &str, code: &str) {
    let loaded = match common::with_api(&[("t.wit", text)]) {
        Ok(l) => l,
        Err(e) => panic!("{what}: does not load: {e}"),
    };
    let codes = common::codes(&loaded);
    assert!(
        codes.contains(code),
        "{what}: expected `{code}`, got {codes:?}\n{text}"
    );
}

fn clean(what: &str, text: &str) {
    let loaded = common::with_api(&[("t.wit", text)]).unwrap_or_else(|e| panic!("{what}: {e}"));
    let diags = vn_idl::lint::lint(&loaded);
    assert!(diags.is_empty(), "{what}: {diags:#?}");
}

const EV: &str = "/// @vn net-event dir=client->sim rate=1/s burst=1 max-bytes=64";

#[test]
fn fixtures_and_a_minimal_package_are_clean() {
    let f = common::fixtures();
    assert!(vn_idl::lint::lint(&f).is_empty());
    clean(
        "event",
        &res(&format!(
            "  {EV}\n  record e {{\n    /// @vn range=1..9\n    a: u8,\n    /// @vn max-len=4\n    s: string,\n    who: entity-id,\n  }}"
        )),
    );
}

#[test]
fn tag_syntax_and_placement() {
    expect(
        "unknown tag",
        &res("  record r {\n    /// @vn rnage=1..2\n    a: u8,\n  }"),
        "unknown-tag",
    );
    expect(
        "duplicate",
        &res("  record r {\n    /// @vn range=1..2 range=1..3\n    a: u8,\n  }"),
        "duplicate-tag",
    );
    expect(
        "bad syntax",
        &res("  record r {\n    /// @vn range=\n    a: u8,\n  }"),
        "tag-syntax",
    );
    expect(
        "flag with value",
        &res("  /// @vn mutating=yes\n  f: func();"),
        "tag-syntax",
    );
    expect(
        "tag lines last",
        &res("  /// @vn cost=cheap\n  /// trailing text\n  f: func();"),
        "misplaced-tag",
    );
    expect(
        "param tag names nothing",
        &res("  /// @vn param=nope max-len=3\n  f: func(s: string);"),
        "misplaced-tag",
    );
}

#[test]
fn range_max_len_finite() {
    expect(
        "range on a record",
        &res("  /// @vn range=1..2\n  record r { a: u8 }"),
        "misplaced-tag",
    );
    expect(
        "range on a string",
        &res("  record r {\n    /// @vn range=1..2\n    a: string,\n  }"),
        "misplaced-tag",
    );
    expect(
        "range beyond u8",
        &res("  record r {\n    /// @vn range=0..300\n    a: u8,\n  }"),
        "tag-value",
    );
    expect(
        "fractional int range",
        &res("  record r {\n    /// @vn range=0.5..2\n    a: u8,\n  }"),
        "tag-value",
    );
    expect(
        "min > max",
        &res("  record r {\n    /// @vn range=5..1\n    a: u8,\n  }"),
        "tag-value",
    );
    expect(
        "max-len on a number",
        &res("  record r {\n    /// @vn max-len=3\n    a: u8,\n  }"),
        "misplaced-tag",
    );
    expect(
        "finite on an int",
        &res("  record r {\n    /// @vn finite\n    a: u8,\n  }"),
        "misplaced-tag",
    );
    expect(
        "finite and allow-nonfinite",
        &res("  record r {\n    /// @vn finite allow-nonfinite\n    a: f32,\n  }"),
        "tag-value",
    );
    clean(
        "finite on list<f32>",
        &res("  record r {\n    /// @vn finite\n    a: list<f32>,\n  }"),
    );
}

#[test]
fn safe_int_and_entity_id() {
    expect("bare u64 field", &res("  record r { a: u64 }"), "bare-u64");
    expect("bare s64 param", &res("  f: func(a: s64);"), "bare-u64");
    expect(
        "entity-id without safe-int",
        &res("  /// @vn entity-id\n  type e = u64;"),
        "safe-int",
    );
    expect(
        "entity-id on u32",
        &res("  /// @vn safe-int entity-id\n  type e = u32;"),
        "safe-int",
    );
    clean(
        "safe-int alias",
        &res("  /// @vn safe-int\n  type n = u64;"),
    );
}

#[test]
fn client_events() {
    expect(
        "no rate",
        &res(
            "  /// @vn net-event dir=client->sim burst=1 max-bytes=8\n  record e {\n    /// @vn range=1..2\n    a: u8,\n  }",
        ),
        "client-event-limits",
    );
    expect(
        "number without range",
        &res(&format!("  {EV}\n  record e {{ a: u8 }}")),
        "client-event-range",
    );
    expect(
        "float without range",
        &res(&format!("  {EV}\n  record e {{ a: f32 }}")),
        "client-event-range",
    );
    expect(
        "string without max-len",
        &res(&format!("  {EV}\n  record e {{ a: string }}")),
        "client-event-max-len",
    );
    expect(
        "list without max-len",
        &res(&format!(
            "  {EV}\n  record e {{\n    /// @vn max-len=2\n    a: list<string>,\n  }}"
        )),
        "client-event-max-len",
    );
    expect(
        "nested record",
        &res(&format!(
            "  record inner {{ n: u16 }}\n  {EV}\n  record e {{ a: inner }}"
        )),
        "client-event-range",
    );
    expect(
        "bad dir",
        &res("  /// @vn net-event dir=client->moon\n  record e { a: bool }"),
        "tag-value",
    );
    clean(
        "server->client needs no limits",
        &res("  /// @vn net-event dir=sim->client max-bytes=64\n  record e { a: u8, s: string }"),
    );
}

#[test]
fn attest_and_reach() {
    let attest =
        "/// @vn net-event dir=client->sim rate=1/s burst=1 max-bytes=8 attest audience=plugin:p/s";
    clean(
        "attest",
        &res(&format!(
            "  {attest}\n  record e {{\n    /// @vn range=1..2\n    a: u8,\n  }}"
        )),
    );
    expect(
        "attest on server->client",
        &res(
            "  /// @vn net-event dir=sim->client max-bytes=8 attest audience=plugin:p/s\n  record e { a: u8 }",
        ),
        "attest-place",
    );
    expect(
        "attest without audience",
        &res(
            "  /// @vn net-event dir=client->sim rate=1/s burst=1 max-bytes=8 attest\n  record e {\n    /// @vn range=1..2\n    a: u8,\n  }",
        ),
        "attest-audience",
    );
    expect(
        "bad audience",
        &res(
            "  /// @vn net-event dir=client->sim rate=1/s burst=1 max-bytes=8 attest audience=http://x\n  record e {\n    /// @vn range=1..2\n    a: u8,\n  }",
        ),
        "attest-audience",
    );
    // Resource services are receipt audiences too: `service:<resource>/<service>` (H2, ADR-0006 P6).
    for good in ["service:shop/orders", "service:acme_shop/orders-2"] {
        clean(
            good,
            &res(&format!(
                "  /// @vn net-event dir=client->service rate=1/s burst=1 max-bytes=8 attest audience={good}\n  record e {{\n    /// @vn range=1..2\n    a: u8,\n  }}"
            )),
        );
    }
    let long_name = "s".repeat(65);
    let long_host = format!("https://{}.org", "a".repeat(130));
    for bad in [
        "service:shop",
        "service:Shop/orders",
        "service:shop/orders/x",
        &format!("service:{long_name}/orders"),
        // above the receipt's 128-byte audience field: it could never be minted
        &long_host,
    ] {
        expect(
            bad,
            &res(&format!(
                "  /// @vn net-event dir=client->service rate=1/s burst=1 max-bytes=8 attest audience={bad}\n  record e {{\n    /// @vn range=1..2\n    a: u8,\n  }}"
            )),
            "attest-audience",
        );
    }
    expect(
        "attest > 768 B",
        &res(
            "  /// @vn net-event dir=client->sim rate=1/s burst=1 max-bytes=1000 attest audience=plugin:p/s\n  record e {\n    /// @vn range=1..2\n    a: u8,\n  }",
        ),
        "attest-size",
    );
    expect(
        "reach on a number",
        &res(&format!(
            "  {EV}\n  record e {{\n    /// @vn reach=interact range=1..2\n    a: u8,\n  }}"
        )),
        "reach-place",
    );
    expect(
        "reach on client->service",
        &res(
            "  /// @vn net-event dir=client->service rate=1/s burst=1 max-bytes=8\n  record e {\n    /// @vn reach=interact\n    who: entity-id,\n  }",
        ),
        "reach-place",
    );
}

fn plugin(body: &str) -> String {
    format!(
        "package t:p@1.0.0;\ninterface types {{\n  use vn:types/core@0.2.0.{{player-id}};\n  record p {{ item: u16, count: u8 }}\n  record q {{ item: u16, who: player-id }}\n}}\n/// @vn plugin-service\ninterface s {{\n  use types.{{p, q}};\n{body}\n}}\n"
    )
}

const EVENTS: &str = "package t:ev@1.0.0;\ninterface types {\n  /// @vn net-event dir=client->sim rate=1/s burst=1 max-bytes=8 attest audience=plugin:t-p/s\n  record buy {\n    /// @vn range=1..9\n    item: u16,\n    /// @vn range=1..9\n    count: u8,\n  }\n  /// @vn net-event dir=client->sim rate=1/s burst=1 max-bytes=8\n  record plain {\n    /// @vn range=1..9\n    item: u16,\n  }\n}\n";

fn expect2(what: &str, text: &str, code: &str) {
    let loaded = common::with_api(&[("ev.wit", EVENTS), ("p.wit", text)])
        .unwrap_or_else(|e| panic!("{what}: {e}"));
    let codes = common::error_codes(&loaded);
    assert!(
        codes.contains(code),
        "{what}: expected `{code}`, got {codes:?}"
    );
}

fn clean2(what: &str, text: &str) {
    let loaded = common::with_api(&[("ev.wit", EVENTS), ("p.wit", text)])
        .unwrap_or_else(|e| panic!("{what}: {e}"));
    let diags = vn_idl::lint::lint(&loaded);
    assert!(diags.is_empty(), "{what}: {diags:#?}");
}

#[test]
fn receipt_bind() {
    let ok = "  /// @vn mutating receipt=t:ev/types.buy receipt-bind(x.item = item, x.count = count) errors=value\n  buy: async func(x: p) -> result<_, u8>;";
    clean2("bound", &plugin(ok));
    expect2(
        "unbound argument",
        &plugin(
            "  /// @vn mutating receipt=t:ev/types.buy receipt-bind(x.item = item)\n  buy: async func(x: p);",
        ),
        "receipt-unbound",
    );
    expect2(
        "not an attest event",
        &plugin(
            "  /// @vn mutating receipt=t:ev/types.plain receipt-bind(x.item = item, x.count = item)\n  buy: async func(x: p);",
        ),
        "receipt-event",
    );
    expect2(
        "no such event",
        &plugin("  /// @vn mutating receipt=t:ev/types.nope\n  buy: async func();"),
        "receipt-event",
    );
    expect2(
        "bad path",
        &plugin(
            "  /// @vn mutating receipt=t:ev/types.buy receipt-bind(x.nope = item, x.item = item, x.count = count)\n  buy: async func(x: p);",
        ),
        "receipt-bind",
    );
    expect2(
        "bad field",
        &plugin(
            "  /// @vn mutating receipt=t:ev/types.buy receipt-bind(x.item = nope, x.count = count)\n  buy: async func(x: p);",
        ),
        "receipt-bind",
    );
    expect2(
        "type mismatch",
        &plugin(
            "  /// @vn mutating receipt=t:ev/types.buy receipt-bind(x.item = count, x.count = item)\n  buy: async func(x: p);",
        ),
        "receipt-bind-type",
    );
    expect2(
        "player-id argument",
        &plugin(
            "  /// @vn mutating receipt=t:ev/types.buy receipt-bind(y.item = item)\n  buy: async func(y: q);",
        ),
        "receipt-player-id",
    );
    expect2(
        "receipt-bind without receipt",
        &plugin("  /// @vn mutating receipt-bind(x.item = item)\n  buy: async func(x: p);"),
        "receipt-event",
    );
    expect(
        "receipt= outside services",
        &res("  /// @vn receipt=t:t/i.e\n  f: func();"),
        "receipt-event",
    );
}

/// A resource service `t:s/shops` with `placement` tags `place` (ADR-0006 rev 4.2: `$key` / `$player`).
fn service(place: &str, body: &str) -> String {
    format!(
        "package t:s@1.0.0;\n/// @vn service {place}\ninterface shops {{\n  use vn:types/core@0.2.0.{{player-id}};\n  /// @vn max-len=32\n  type shop-id = string;\n  type item-key = u16;\n  record p {{ item: u16, count: u8 }}\n{body}\n}}\n"
    )
}

#[test]
fn keyed_service_receipts_bind_the_key() {
    let m = |bind: &str| {
        format!(
            "  /// @vn mutating callers=self-sim receipt=t:ev/types.buy receipt-bind({bind})\n  buy: async func(x: p);"
        )
    };
    clean2(
        "keyed by player: $key = $player",
        &service(
            "placement=keyed key=player-id",
            &m("$key = $player, x.item = item, x.count = count"),
        ),
    );
    clean2(
        "keyed by an event field",
        &service(
            "placement=keyed key=item-key",
            &m("$key = item, x.item = item, x.count = count"),
        ),
    );
    clean2(
        "singletons need no key binding",
        &service("placement=singleton", &m("x.item = item, x.count = count")),
    );
    expect2(
        "keyed without $key",
        &service(
            "placement=keyed key=player-id",
            &m("x.item = item, x.count = count"),
        ),
        "receipt-bind-key",
    );
    expect2(
        "$key in a singleton",
        &service(
            "placement=singleton",
            &m("$key = $player, x.item = item, x.count = count"),
        ),
        "receipt-bind",
    );
    expect2(
        "$key type differs from $player",
        &service(
            "placement=keyed key=shop-id",
            &m("$key = $player, x.item = item, x.count = count"),
        ),
        "receipt-bind-type",
    );
    expect2(
        "$player on the left",
        &service(
            "placement=keyed key=player-id",
            &m("$key = $player, $player = item, x.item = item, x.count = count"),
        ),
        "receipt-bind",
    );
    expect2(
        "$key on the right",
        &service(
            "placement=keyed key=player-id",
            &m("$key = $player, x.item = $key, x.count = count"),
        ),
        "receipt-bind",
    );
    expect2(
        "$key in a plugin service",
        &plugin(
            "  /// @vn mutating receipt=t:ev/types.buy receipt-bind($key = $player, x.item = item, x.count = count)\n  buy: async func(x: p);",
        ),
        "receipt-bind",
    );
}

#[test]
fn fenced_and_mutating() {
    expect2(
        "reserved `opts` parameter",
        &plugin("  /// @vn mutating\n  credit: async func(opts: u8);"),
        "reserved-param",
    );
    expect2(
        "fenced without mutating",
        &plugin("  /// @vn fenced\n  credit: async func();"),
        "fenced-mutating",
    );
    clean2(
        "fenced plugin call takes the fence from call opts",
        &plugin("  /// @vn mutating fenced\n  credit: async func();"),
    );
    expect(
        "fenced host function without a fence",
        &res("  /// @vn mutating fenced\n  f: func(a: u8);"),
        "fenced-option",
    );
    clean(
        "fenced host function with a lease",
        &res("  /// @vn mutating fenced\n  f: func(l: lease);"),
    );
}

#[test]
fn services_exports_and_callers() {
    expect(
        "service without callers",
        "package t:t@1.0.0;\n/// @vn service\ninterface s {\n  f: async func();\n}\n",
        "service-callers",
    );
    expect(
        "callers on a plain interface",
        &res("  /// @vn callers=self\n  f: func();"),
        "misplaced-tag",
    );
    expect(
        "unknown caller",
        "package t:t@1.0.0;\n/// @vn export\ninterface s {\n  /// @vn callers=everyone\n  f: func();\n}\n",
        "tag-value",
    );
    expect(
        "keyed without key",
        "package t:t@1.0.0;\n/// @vn service placement=keyed\ninterface s {\n  /// @vn callers=self\n  f: async func();\n}\n",
        "service-placement",
    );
    let loaded = common::with_api(&[("t.wit", "package t:t@1.0.0;\n/// @vn export\ninterface s {\n  /// @vn callers=any-resource\n  f: func();\n}\n")]).unwrap();
    let diags = vn_idl::lint::lint(&loaded);
    assert!(
        diags
            .iter()
            .any(|d| d.code == "any-resource" && d.severity == vn_idl::lint::Severity::Warning)
    );
    assert!(!vn_idl::lint::has_errors(&diags));
}

#[test]
fn records_and_open_types() {
    expect(
        "component without max-bytes",
        &res("  /// @vn component\n  record c { a: u8 }"),
        "component-max-bytes",
    );
    expect(
        "state without scope",
        &res("  /// @vn state max-bytes=8\n  record s { a: u8 }"),
        "state-scope",
    );
    expect(
        "two record kinds",
        &res("  /// @vn component state max-bytes=8 scope=world\n  record c { a: u8 }"),
        "record-kind",
    );
    expect(
        "replicate without component",
        &res("  /// @vn replicate=owner\n  record c { a: u8 }"),
        "misplaced-tag",
    );
    expect(
        "open enum without other",
        &res("  /// @vn open\n  enum e { a, b }"),
        "open-other",
    );
    expect(
        "open variant with payload other",
        &res("  /// @vn open\n  variant v { other(u8), b }"),
        "open-other",
    );
}

/// A `vn:*` package (gated) with interfaces and a client world.
fn fw(iface_tags: &str, extra: &str) -> String {
    format!(
        "package vn:t@0.2.0;\n{iface_tags}\n@since(version = 0.1.0)\ninterface a {{\n  @since(version = 0.1.0)\n  f: func();\n}}\n{extra}\n@since(version = 0.1.0)\nworld client {{\n  @since(version = 0.1.0)\n  import a;\n}}\n"
    )
}

#[test]
fn server_only_exclusive_with_provenance() {
    expect(
        "server-only in the client world",
        &fw("/// @vn server-only", ""),
        "client-server-only",
    );
    clean("baseline interface in the client world", &fw("", ""));
    expect(
        "exclusive-with an unknown capability",
        &fw("/// @vn exclusive-with=no.such", ""),
        "exclusive-with",
    );
    expect(
        "exclusive-with itself",
        &fw("/// @vn capability=x exclusive-with=x", ""),
        "exclusive-with",
    );
    clean(
        "exclusive-with a known capability",
        &fw("/// @vn exclusive-with=http", ""),
    );
    expect(
        "provenance other than first-party",
        &fw("/// @vn provenance=third-party", ""),
        "tag-value",
    );
    expect(
        "bad capability id",
        &fw("/// @vn capability=Not_Kebab", ""),
        "tag-value",
    );
}

#[test]
fn spatial_and_function_capability() {
    clean("spatial function", &res("  /// @vn spatial\n  f: func();"));
    expect(
        "spatial on an interface",
        "package t:t@1.0.0;\n/// @vn spatial\ninterface i {\n  f: func();\n}\n",
        "misplaced-tag",
    );
    clean(
        "function-level capability",
        &res("  /// @vn capability=instances.move.locked\n  f: func();"),
    );
    expect(
        "bad function-level capability",
        &res("  /// @vn capability=Bad_Cap\n  f: func();"),
        "tag-value",
    );
    expect(
        "errors=value without result",
        &res("  /// @vn errors=value\n  f: func();"),
        "misplaced-tag",
    );
}

/// Like [`expect`] / [`clean`] but without `sdk/api` (own train).
fn expect_alone(what: &str, text: &str, code: &str) {
    let loaded = common::sources(&[("t.wit", text)]).unwrap_or_else(|e| panic!("{what}: {e}"));
    let codes = common::codes(&loaded);
    assert!(
        codes.contains(code),
        "{what}: expected `{code}`, got {codes:?}"
    );
}

fn clean_alone(what: &str, text: &str) {
    let loaded = common::sources(&[("t.wit", text)]).unwrap_or_else(|e| panic!("{what}: {e}"));
    let diags = vn_idl::lint::lint(&loaded);
    assert!(diags.is_empty(), "{what}: {diags:#?}");
}

/// `vn:mgmt` is the management catalogue, never a script API (ADR-0006 revision 4.2 §11): a world that imports or
/// exports one of its interfaces, directly or through a `use` (wit-parser adds it implicitly), is refused; the
/// catalogue's own package may reference itself; sdk/api has no `vn:mgmt` left.
#[test]
fn no_script_world_reaches_the_management_catalogue() {
    const MGMT: &str = "package vn:mgmt@0.2.0;\n@since(version = 0.2.0)\ninterface sessions {\n  \
                        @since(version = 0.2.0)\n  record kick-args { session: u64 }\n  \
                        @since(version = 0.2.0)\n  kick: func(a: kick-args);\n}\n\
                        @since(version = 0.2.0)\ninterface sessions-dispatch {\n  @since(version = 0.2.0)\n  \
                        on-kick: func();\n}\n";
    let world = |item: &str| {
        format!(
            "package vn:t@0.2.0;\n@since(version = 0.2.0)\ninterface a {{\n  @since(version = 0.2.0)\n  \
             use vn:mgmt/sessions@0.2.0.{{kick-args}};\n  @since(version = 0.2.0)\n  f: func(k: kick-args);\n}}\n\
             @since(version = 0.2.0)\ninterface b {{\n  @since(version = 0.2.0)\n  g: func();\n}}\n\
             @since(version = 0.2.0)\nworld sim {{\n{item}}}\n"
        )
    };
    let codes = |text: &str| {
        let loaded = common::sources(&[("mgmt.wit", MGMT), ("t.wit", text)])
            .unwrap_or_else(|e| panic!("{e}\n{text}"));
        common::error_codes(&loaded)
    };
    for (what, item) in [
        (
            "import",
            "  @since(version = 0.2.0)\n  import vn:mgmt/sessions@0.2.0;\n",
        ),
        (
            "export",
            "  @since(version = 0.2.0)\n  export vn:mgmt/sessions-dispatch@0.2.0;\n",
        ),
        ("through a use", "  @since(version = 0.2.0)\n  import a;\n"),
    ] {
        let found = codes(&world(item));
        assert!(found.contains("world-mgmt"), "{what}: {found:?}");
    }
    let found = codes(&world("  @since(version = 0.2.0)\n  import b;\n"));
    assert!(!found.contains("world-mgmt"), "{found:?}");
    // The catalogue's own worlds are not script worlds.
    let own = format!(
        "{MGMT}@since(version = 0.2.0)\nworld sim {{\n  @since(version = 0.2.0)\n  import sessions;\n}}\n"
    );
    let loaded = common::sources(&[("mgmt.wit", &own)]).unwrap_or_else(|e| panic!("{e}"));
    assert!(
        !common::error_codes(&loaded).contains("world-mgmt"),
        "{own}"
    );
    // sdk/api itself: script commands live in vn:runtime since 0.2.0.
    let api = common::sdk_api();
    assert!(
        api.api.packages.iter().all(|p| p.name != "vn:mgmt"),
        "sdk/api still has vn:mgmt"
    );
}

#[test]
fn one_version_train() {
    // a vn:* package on another train than sdk/api's
    expect(
        "two trains",
        "package vn:t@0.1.1;\n@since(version = 0.1.0)\ninterface a {\n  @since(version = 0.1.0)\n  f: func();\n}\n",
        "train-version",
    );
}

#[test]
fn gates_and_deprecation() {
    let ungated = "package vn:t@0.1.1;\ninterface a {\n  f: func();\n}\n";
    expect_alone("vn:* item without a gate", ungated, "gate-missing");
    let dep = "package vn:t@0.2.0;\n@since(version = 0.1.0)\ninterface a {\n  @since(version = 0.1.0)\n  @deprecated(version = 0.2.0)\n  f: func();\n}\n";
    expect_alone(
        "deprecated without replaced-by",
        dep,
        "deprecated-replaced-by",
    );
    let dep2 = dep.replace(
        "  @since(version = 0.1.0)\n  @deprecated",
        "  /// @vn replaced-by=vn:t/a#nope\n  @since(version = 0.1.0)\n  @deprecated",
    );
    expect_alone("replaced-by names nothing", &dep2, "deprecated-replaced-by");
    let dep3 = dep
        .replace(
            "  @since(version = 0.1.0)\n  @deprecated",
            "  /// @vn replaced-by=vn:t/a#g\n  @since(version = 0.1.0)\n  @deprecated",
        )
        .replace(
            "  f: func();\n",
            "  f: func();\n  @since(version = 0.2.0)\n  g: func();\n",
        );
    clean_alone("deprecated with replaced-by", &dep3);
}

#[test]
fn sdk_api_capability_rules_hold() {
    let api = common::sdk_api().api;
    let index = vn_idl::ir::Index::new(&api);
    let http = index.iface("vn:http/http").unwrap();
    assert_eq!(http.tags.value("exclusive-with"), Some("script.eval"));
    let eval = index.iface("vn:runtime/eval").unwrap();
    assert_eq!(eval.capability(), "script.eval");
    assert_eq!(eval.tags.value("provenance"), Some("first-party"));
    assert!(eval.is_server_only() && !eval.sides.contains("client"));
    for (_, i) in index.interfaces() {
        if i.sides.contains("client") {
            assert!(!i.is_server_only(), "{} reaches the client", i.path);
        }
    }
    // D11: no money, item or database type in any vn:* package
    for (_, i) in index.interfaces() {
        for t in &i.types {
            for bad in [
                "amount",
                "money",
                "currency",
                "item",
                "inventory",
                "sql",
                "ledger",
            ] {
                assert!(
                    !t.name.split('-').any(|w| w == bad),
                    "{}.{} looks like gameplay or DB API (D11)",
                    i.path,
                    t.name
                );
            }
        }
    }
}
