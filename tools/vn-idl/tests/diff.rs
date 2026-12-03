// SPDX-License-Identifier: MIT OR Apache-2.0
//! The versioning gate (ADR-0006 §4.3): every seeded forbidden change is caught (§9 exit criterion
//! f), every allowed evolution passes, ordinals are append-only, and the lock round-trips.

mod common;

use vn_idl::diff::{Level, Lock, Report, diff};

const BASE: &str = r#"
package vn:demo@1.0.0;

@since(version = 1.0.0)
interface api {
  /// @vn safe-int
  @since(version = 1.0.0)
  type id = u64;

  /// @vn options
  @since(version = 1.0.0)
  record opts {
    a: option<u32>,
  }

  @since(version = 1.0.0)
  record point {
    /// @vn range=0..100
    x: u32,
    /// @vn max-len=16
    name: string,
    maybe: option<u8>,
  }

  /// @vn open
  @since(version = 1.0.0)
  enum color {
    other,
    red,
    green,
  }

  @since(version = 1.0.0)
  enum shape {
    circle,
    square,
  }

  /// Read a point.
  /// @vn cost=cheap
  @since(version = 1.0.0)
  get: func(i: id) -> option<point>;

  @since(version = 1.0.0)
  put: func(p: point, o: opts) -> result<_, color>;

  /// @vn replaced-by=vn:demo/api#put
  @since(version = 1.0.0)
  @deprecated(version = 1.0.0)
  old: func();

  @unstable(feature = vn-demo-x)
  exp: func(n: u32);
}

@since(version = 1.0.0)
world sim {
  @since(version = 1.0.0)
  import api;
}
"#;

const OWNER: &str = r#"
package acme:x@1.0.0;

interface types {
  /// @vn net-event dir=client->sim rate=1/s burst=1 max-bytes=8
  record a {
    /// @vn range=1..2
    v: u8,
  }
  /// @vn net-event dir=client->sim rate=1/s burst=1 max-bytes=8
  record b {
    /// @vn range=1..2
    v: u8,
  }
  ping: func();
}
"#;

fn lock_of(text: &str) -> Lock {
    let loaded = common::sources(&[("base.wit", text)]).unwrap_or_else(|e| panic!("base: {e}"));
    let lock = Lock::build(&loaded.api, None);
    // through JSON, as CI reads it from disk
    Lock::from_json(&lock.to_json().unwrap()).unwrap()
}

fn run(base: &str, new: &str) -> Report {
    let old = lock_of(base);
    let loaded = common::sources(&[("new.wit", new)]).unwrap_or_else(|e| panic!("new: {e}\n{new}"));
    diff(&old, &loaded.api)
}

fn edit(text: &str, from: &str, to: &str) -> String {
    assert!(text.contains(from), "seed does not apply: {from:?}");
    text.replacen(from, to, 1)
}

fn show(r: &Report) -> String {
    r.findings
        .iter()
        .map(|f| f.to_string())
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn identical_api_has_no_findings() {
    let r = run(BASE, BASE);
    assert!(r.findings.is_empty(), "{}", show(&r));
    // docs are not part of the contract
    let r = run(
        BASE,
        &edit(BASE, "/// Read a point.", "/// Read one point by id."),
    );
    assert!(r.findings.is_empty(), "{}", show(&r));
}

/// (seed, expected forbidden code)
fn forbidden_seeds() -> Vec<(&'static str, String, &'static str)> {
    let b = BASE;
    vec![
        (
            "remove a function",
            edit(
                b,
                "  @since(version = 1.0.0)\n  get: func(i: id) -> option<point>;\n",
                "",
            ),
            "removed",
        ),
        (
            "rename a function",
            edit(b, "get: func(i: id)", "fetch: func(i: id)"),
            "removed",
        ),
        (
            "reorder fields",
            edit(
                b,
                "    /// @vn range=0..100\n    x: u32,\n    /// @vn max-len=16\n    name: string,",
                "    /// @vn max-len=16\n    name: string,\n    /// @vn range=0..100\n    x: u32,",
            ),
            "reordered",
        ),
        (
            "change a field type",
            edit(b, "    x: u32,", "    x: u16,"),
            "type-changed",
        ),
        (
            "append a field to a frozen record",
            edit(
                b,
                "    maybe: option<u8>,\n",
                "    maybe: option<u8>,\n    extra: option<u8>,\n",
            ),
            "member-added",
        ),
        (
            "append a case to a closed enum",
            edit(b, "    square,\n", "    square,\n    triangle,\n"),
            "member-added",
        ),
        (
            "reorder enum cases",
            edit(b, "    circle,\n    square,", "    square,\n    circle,"),
            "reordered",
        ),
        (
            "remove an enum case",
            edit(b, "    green,\n", ""),
            "member-removed",
        ),
        (
            "optional to required",
            edit(b, "maybe: option<u8>", "maybe: u8"),
            "optional-to-required",
        ),
        (
            "change a parameter type",
            edit(b, "get: func(i: id)", "get: func(i: u32)"),
            "type-changed",
        ),
        (
            "add a parameter",
            edit(b, "get: func(i: id)", "get: func(i: id, j: u32)"),
            "member-added",
        ),
        (
            "change a result",
            edit(b, "-> option<point>;", "-> point;"),
            "result-changed",
        ),
        (
            "make a function async",
            edit(b, "get: func(", "get: async func("),
            "async-changed",
        ),
        (
            "change an alias target",
            edit(b, "type id = u64;", "type id = u32;"),
            "type-changed",
        ),
        (
            "edit @since",
            edit(
                b,
                "  @since(version = 1.0.0)\n  get:",
                "  @since(version = 0.9.0)\n  get:",
            ),
            "since-changed",
        ),
        (
            "destabilize",
            edit(
                b,
                "  @since(version = 1.0.0)\n  put:",
                "  @unstable(feature = vn-demo-y)\n  put:",
            ),
            "destabilized",
        ),
        (
            "narrow a range",
            edit(b, "range=0..100", "range=0..50"),
            "range-narrowed",
        ),
        (
            "add a range",
            edit(
                b,
                "    maybe: option<u8>,",
                "    /// @vn range=0..9\n    maybe: option<u8>,",
            ),
            "range-narrowed",
        ),
        (
            "lower max-len",
            edit(b, "max-len=16", "max-len=8"),
            "limit-lowered",
        ),
        (
            "add a contract tag",
            edit(b, "/// @vn cost=cheap\n", "/// @vn cost=cheap spatial\n"),
            "tag-changed",
        ),
        (
            "drop `open`",
            edit(b, "  /// @vn open\n", ""),
            "tag-changed",
        ),
        (
            "drop `options`",
            edit(b, "  /// @vn options\n", ""),
            "tag-changed",
        ),
        (
            "remove a world import",
            edit(b, "  @since(version = 1.0.0)\n  import api;\n", ""),
            "removed",
        ),
        (
            "new item claims an old @since",
            edit(
                b,
                "  @unstable(feature = vn-demo-x)",
                "  @since(version = 1.0.0)\n  extra: func();\n\n  @unstable(feature = vn-demo-x)",
            ),
            "since-too-old",
        ),
        (
            "remove a deprecated item without a major",
            edit(
                b,
                "  /// @vn replaced-by=vn:demo/api#put\n  @since(version = 1.0.0)\n  @deprecated(version = 1.0.0)\n  old: func();\n",
                "",
            ),
            "removed",
        ),
        (
            "deprecate in an already-locked release",
            edit(
                b,
                "  @since(version = 1.0.0)\n  put:",
                "  @since(version = 1.0.0)\n  @deprecated(version = 1.0.0)\n  put:",
            ),
            "deprecated-in-past",
        ),
        (
            "train goes backwards",
            b.replace("1.0.0", "0.9.0"),
            "train-backwards",
        ),
        (
            "remove an interface",
            edit(b, "interface api {", "interface api2 {").replace("import api;", "import api2;"),
            "removed",
        ),
    ]
}

#[test]
fn every_seeded_forbidden_change_is_caught() {
    let mut missed = Vec::new();
    for (what, new, code) in forbidden_seeds() {
        let r = run(BASE, &new);
        let hit = r.forbidden().any(|f| f.code == code);
        if !r.has_forbidden() || !hit {
            missed.push(format!(
                "{what}: expected forbidden `{code}`, got:\n{}",
                show(&r)
            ));
        }
    }
    assert!(missed.is_empty(), "{}", missed.join("\n\n"));
}

#[test]
fn allowed_evolutions_pass() {
    let b11 = edit(BASE, "package vn:demo@1.0.0;", "package vn:demo@1.1.0;");
    let cases: Vec<(&str, String, &str)> = vec![
        (
            "add a function",
            edit(
                &b11,
                "  @unstable(feature = vn-demo-x)",
                "  @since(version = 1.1.0)\n  added: func();\n\n  @unstable(feature = vn-demo-x)",
            ),
            "added",
        ),
        (
            "add an interface",
            format!(
                "{b11}\n@since(version = 1.1.0)\ninterface more {{\n  @since(version = 1.1.0)\n  f: func();\n}}\n"
            ),
            "added",
        ),
        (
            "append a case to an open enum",
            edit(&b11, "    green,\n", "    green,\n    blue,\n"),
            "case-appended",
        ),
        (
            "append an option to an options record",
            edit(
                &b11,
                "    a: option<u32>,\n",
                "    a: option<u32>,\n    b: option<string>,\n",
            ),
            "option-appended",
        ),
        (
            "widen a range",
            edit(&b11, "range=0..100", "range=0..200"),
            "range-widened",
        ),
        (
            "raise max-len",
            edit(&b11, "max-len=16", "max-len=32"),
            "limit-raised",
        ),
        (
            "change cost",
            edit(&b11, "cost=cheap", "cost=normal"),
            "doc-tag-changed",
        ),
        (
            "deprecate",
            edit(
                &b11,
                "  @since(version = 1.0.0)\n  put:",
                "  /// @vn replaced-by=vn:demo/api#get\n  @since(version = 1.0.0)\n  @deprecated(version = 1.1.0)\n  put:",
            ),
            "deprecated",
        ),
        (
            "change an unstable item",
            edit(&b11, "exp: func(n: u32);", "exp: func(n: string, m: u8);"),
            "unstable-changed",
        ),
        (
            "remove an unstable item",
            edit(
                &b11,
                "  @unstable(feature = vn-demo-x)\n  exp: func(n: u32);\n",
                "",
            ),
            "unstable-removed",
        ),
        (
            "stabilize",
            edit(
                &b11,
                "@unstable(feature = vn-demo-x)",
                "@since(version = 1.1.0)",
            ),
            "stabilized",
        ),
        (
            "remove a deprecated item at the next major",
            edit(
                &edit(BASE, "package vn:demo@1.0.0;", "package vn:demo@2.0.0;"),
                "  /// @vn replaced-by=vn:demo/api#put\n  @since(version = 1.0.0)\n  @deprecated(version = 1.0.0)\n  old: func();\n",
                "",
            ),
            "removed-at-major",
        ),
    ];
    let mut bad = Vec::new();
    for (what, new, code) in cases {
        let r = run(BASE, &new);
        if r.has_forbidden() || r.with_code(code).is_empty() {
            bad.push(format!(
                "{what}: expected only allowed changes incl. `{code}`, got:\n{}",
                show(&r)
            ));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n\n"));
}

#[test]
fn loosening_finiteness_warns_and_tightening_fails() {
    let base = edit(BASE, "    x: u32,", "    x: u32,\n    f: f32,");
    let r = run(
        &base,
        &edit(
            &base,
            "    f: f32,",
            "    /// @vn allow-nonfinite\n    f: f32,",
        ),
    );
    assert!(
        !r.has_forbidden()
            && r.findings
                .iter()
                .any(|f| f.level == Level::Warning && f.code == "loosened"),
        "{}",
        show(&r)
    );
    let r = run(
        &base,
        &edit(&base, "    f: f32,", "    /// @vn finite\n    f: f32,"),
    );
    assert!(r.forbidden().any(|f| f.code == "tightened"), "{}", show(&r));
}

#[test]
fn owner_packages_version_as_a_whole() {
    // unchanged
    assert!(run(OWNER, OWNER).findings.is_empty());
    // a new function without a version bump
    let added = edit(OWNER, "  ping: func();", "  ping: func();\n  pong: func();");
    let r = run(OWNER, &added);
    assert!(
        r.forbidden().any(|f| f.code == "version-not-bumped"),
        "{}",
        show(&r)
    );
    // with a bump it is allowed
    let bumped = edit(&added, "acme:x@1.0.0", "acme:x@1.1.0");
    let r = run(OWNER, &bumped);
    assert!(!r.has_forbidden(), "{}", show(&r));
    // owner packages follow the same freeze rules
    let r = run(
        OWNER,
        &edit(
            &edit(OWNER, "acme:x@1.0.0", "acme:x@1.1.0"),
            "range=1..2\n    v: u8,\n  }\n  /// @vn net-event",
            "range=1..1\n    v: u8,\n  }\n  /// @vn net-event",
        ),
    );
    assert!(
        r.forbidden().any(|f| f.code == "range-narrowed"),
        "{}",
        show(&r)
    );
}

#[test]
fn ordinals_are_append_only() {
    let old = lock_of(OWNER);
    let p = &old.packages["acme:x"];
    assert_eq!(p.ordinals.get("acme:x/types.a"), Some(&1));
    assert_eq!(p.ordinals.get("acme:x/types.b"), Some(&2));
    // remove `a`, add `c`: b keeps 2, c gets 3, a is retired
    let new_text = OWNER
        .replacen("  /// @vn net-event dir=client->sim rate=1/s burst=1 max-bytes=8\n  record a {\n    /// @vn range=1..2\n    v: u8,\n  }\n", "", 1)
        .replace("  ping: func();", "  /// @vn net-event dir=client->sim rate=1/s burst=1 max-bytes=8\n  record c {\n    /// @vn range=1..2\n    v: u8,\n  }\n  ping: func();");
    let loaded = common::sources(&[("x.wit", &new_text)]).unwrap();
    let lock2 = Lock::build(&loaded.api, Some(&old));
    let p2 = &lock2.packages["acme:x"];
    assert_eq!(p2.ordinals.get("acme:x/types.b"), Some(&2));
    assert_eq!(p2.ordinals.get("acme:x/types.c"), Some(&3));
    assert_eq!(p2.retired.get("acme:x/types.a"), Some(&1));
    assert_ne!(p.schema_hash, p2.schema_hash);
    // re-adding `a` never reuses a retired ordinal
    let back = common::sources(&[("x.wit", OWNER)]).unwrap();
    let lock3 = Lock::build(&back.api, Some(&lock2));
    assert_eq!(
        lock3.packages["acme:x"].ordinals.get("acme:x/types.a"),
        Some(&4)
    );
    assert_eq!(lock2.ordinal("acme:x/types.c"), Some(3));
    // the removal itself is forbidden in the diff
    let r = diff(&old, &loaded.api);
    assert!(
        r.forbidden()
            .any(|f| f.code == "removed" && f.item == "acme:x/types.a"),
        "{}",
        show(&r)
    );
}

#[test]
fn schema_hash_is_stable() {
    assert_eq!(lock_of(BASE), lock_of(BASE));
    let a = lock_of(BASE).packages["vn:demo"].schema_hash.clone();
    let b = lock_of(&edit(BASE, "max-len=16", "max-len=17")).packages["vn:demo"]
        .schema_hash
        .clone();
    assert_ne!(a, b);
    assert!(a.starts_with("sha256:") && a.len() == 7 + 64);
}

#[test]
fn changelog_lists_allowed_changes() {
    let new = edit(
        &edit(BASE, "package vn:demo@1.0.0;", "package vn:demo@1.1.0;"),
        "  @unstable(feature = vn-demo-x)",
        "  @since(version = 1.1.0)\n  added: func();\n\n  @unstable(feature = vn-demo-x)",
    );
    let log = run(BASE, &new).changelog();
    assert!(
        log.contains("### Added") && log.contains("vn:demo/api#added"),
        "{log}"
    );
}

/// An interface deprecated in train 0.1.1 (`vn:old/cmds`, imported by a world) whose replacement
/// (`vn:demo/cmds`) is unstable until the train moves on: the shape of the `vn:mgmt/commands` ->
/// `vn:runtime/commands` move (ADR-0006 revision 4.2 §11). `{deprecated}` is the deprecation gate.
const MOVE_OLD_PKG: &str = r#"
package vn:old@0.1.1;

/// @vn replaced-by=vn:demo/cmds
@since(version = 0.1.0)
{deprecated}
interface cmds {
  @since(version = 0.1.0)
  record inv {
    n: u32,
  }

  @since(version = 0.1.0)
  run: func(i: inv);
}
"#;

const MOVE_OLD_DEMO: &str = r#"
package vn:demo@0.1.1;

@unstable(feature = vn-demo-cmds)
interface cmds {
  @unstable(feature = vn-demo-cmds)
  record inv {
    n: u32,
  }

  @unstable(feature = vn-demo-cmds)
  run: func(i: inv);
}

@since(version = 0.1.0)
world sim {
  @since(version = 0.1.0)
  import vn:old/cmds@0.1.1;
}
"#;

/// The train after the move: `vn:old` is gone, `vn:demo/cmds` is stable and imported instead.
const MOVE_NEW_DEMO: &str = r#"
package vn:demo@{train};

@since(version = {train})
interface cmds {
  @since(version = {train})
  record inv {
    n: u32,
  }

  @since(version = {train})
  run: func(i: inv);
}

@since(version = 0.1.0)
world sim {
  @since(version = {train})
  import cmds;
}
"#;

fn run_move(deprecated: bool, train: &str) -> Report {
    let gate = if deprecated {
        "@deprecated(version = 0.1.1)"
    } else {
        ""
    };
    let old_pkg = MOVE_OLD_PKG.replace("{deprecated}", gate);
    let old = common::sources(&[("old.wit", &old_pkg), ("demo.wit", MOVE_OLD_DEMO)])
        .unwrap_or_else(|e| panic!("old: {e}"));
    let old = Lock::from_json(&Lock::build(&old.api, None).to_json().unwrap()).unwrap();
    let new = MOVE_NEW_DEMO.replace("{train}", train);
    let new = common::sources(&[("demo.wit", &new)]).unwrap_or_else(|e| panic!("new: {e}\n{new}"));
    diff(&old, &new.api)
}

/// A deprecation covers what the item carries: at a breaking bump a deprecated interface leaves with its members
/// (which carry no gate of their own) and the world imports that name it. Before the fix the package removal and
/// the world import were `forbidden[removed]`, so a deprecated, world-imported interface could never be removed.
#[test]
fn a_deprecated_interface_leaves_with_its_members_and_world_entries_at_a_breaking_bump() {
    let r = run_move(true, "0.2.0");
    assert!(r.breaking_bump, "0.1.1 -> 0.2.0 is breaking while 0.x");
    assert!(!r.has_forbidden(), "{}", show(&r));
    let removed: Vec<&str> = r
        .with_code("removed-at-major")
        .iter()
        .map(|f| f.item.as_str())
        .collect();
    assert_eq!(
        removed,
        ["vn:demo/sim>import:vn:old/cmds", "vn:old"],
        "{}",
        show(&r)
    );
    assert!(
        !r.with_code("stabilized").is_empty() && !r.with_code("added").is_empty(),
        "{}",
        show(&r)
    );
}

/// The inheritance does not loosen the gate: without a breaking bump, or without the deprecation, the same removal is
/// still forbidden.
#[test]
fn removing_a_world_imported_interface_still_needs_its_deprecation_and_a_breaking_bump() {
    for (deprecated, train) in [(true, "0.1.2"), (false, "0.2.0")] {
        let r = run_move(deprecated, train);
        let forbidden: Vec<(&str, &str)> =
            r.forbidden().map(|f| (f.code, f.item.as_str())).collect();
        assert_eq!(
            forbidden,
            [
                ("removed", "vn:demo/sim>import:vn:old/cmds"),
                ("removed", "vn:old")
            ],
            "deprecated={deprecated} train={train}:\n{}",
            show(&r)
        );
    }
}

#[test]
fn sdk_api_is_compatible_with_its_lock() {
    let old = Lock::read(&common::sdk_api_dir().join("api.lock.json")).unwrap();
    let r = diff(&old, &common::sdk_api().api);
    assert!(r.findings.is_empty(), "{}", show(&r));
}
