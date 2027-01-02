# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Praxis Contributors
"""Tests of `check_trusted.py`. Most of them hide something from the scan, which must notice.

Usage (from the repo root):

  python3 -m unittest discover verification/verus
"""

from __future__ import annotations

import re
import tempfile
import unittest
from pathlib import Path

import check_trusted

PROVED = """\
/// Applies.
#[cfg_attr(verus, verus_spec(result =>
    ensures
        grows(*old(a), *final(a)),
        result is Err ==> same(
            *old(a),
            *final(a),
        ),
))]
pub fn apply(a: &mut u32) -> Result<(), ()> {
    step(a)
}
"""
LISTED = """\
#[cfg_attr(verus, verus_verify(external_derive))]
struct S {
    a: u8,
}
"""
START = "use vstd::prelude::*;\n\n"
FOLDERS = {"proof_folders": ["src"]}
SLOTS = {
    "types": ["src"],
    "slots": ["src/types.rs#struct Slots"],
    "outside_types": {"Arc": "std::sync::Arc", "String": ""},
}
REFUSED = re.compile("listed 0 times|not allowed here")

# Code beside a proof that Verus may believe, not see, or read differently from what ships.
UNLISTED = [
    "#[cfg(not(verus))]\nfn swap() {}",
    '#[cfg_attr(verus, path = "other.rs")]\nmod steps;',
    "#[cfg(verus)]\nfn swap() {}",
    "#[cfg(verus)]\nmod std;",
    "#[cfg(verus)]\nuse fake as real;",
    "fn swap() {\n    if cfg!(verus) {}\n}",
    "macro_rules! swap {\n    () => {};\n}",
    "#[cfg( not( verus ))]\nfn swap() {}",
    "#[cfg(any(verus, test))]\nfn swap() {}",
    "#[cfg(all(unix, not(any(verus))))]\nfn swap() {}",
    '#[cfg_attr(not(verus), path = "a.rs")]\nmod a;',
    "#[cfg_attr(verus, verus_verify, cfg(any()))]\nfn swap() {}",
    "#[cfg_attr(all(verus), verus_verify)]\nfn swap() {}",
    "#[cfg(verus)]\nuse super::fake::step;",
    "#[cfg(verus)]\nuse vstd::{fake as step};",
    "#[cfg(verus_keep_ghost)]\nfn swap() {}",
    'fn x() {\n    tracing::warn!(kept = state.take(), "x");\n}',
    'fn x() {\n    warn!("{}", { state = 1; 2 });\n}',
    "fn x() -> bool {\n    cfg![debug_assertions]\n}",
    "fn x() {\n    std::cfg_select! { unix => {} _ => {} }\n}",
    "fn x() {\n    debug_assert!(state.take());\n}",
    'fn x() -> bool {\n    option_env!("A").is_some()\n}',
    "fn x() {\n    in_release! { state.clear(); }\n}",
    'include!("more.in");',
    '#[path = "more.in"]\nmod more;',
    'fn x() {\n    tracing::debug!(a = ?state.b = None, "x");\n}',
    'fn x() {\n    tracing::debug!(\n\n        a = ?state.take(),\n        "x"\n    );\n}',
    'use tracing::debug as note;\n\nfn x() {\n    note!(a = ?state.take(), "x");\n}',
    "#[cfg_attr(verus, verus_verify(dual_spec(grows)))]\nfn x() {}",
    'fn x() {\n    tracing::debug!("{:?}", state.b = None);\n}',
    'fn x() -> Option<u8> {\n    tracing::debug!(status = state.status?, "x");\n    None\n}',
    'fn x() {\n    tracing::debug!(added = returned - standing, "x");\n}',
    'fn x() {\n    tracing::debug!(added = note(state), "x");\n}',
    'fn x() {\n    tracing::debug!(depth = ?(state.depth >>= 1), "x");\n}',
    'fn x() {\n    tracing::debug!(depth = ?(state.depth <<= 1), "x");\n}',
    'fn x() {\n    tracing::debug!(depth = 1 << state.depth, "x");\n}',
    'fn x() {\n    tracing::debug!(added = state.as_ref().map(note), "x");\n}',
    'fn x() {\n    tracing::debug!(added = (note)(state), "x");\n}',
    'fn x() {\n    tracing::debug!(added = note::<(u8, u8)>(state), "x");\n}',
    'fn x() {\n    tracing::debug!(added = state.map::<bool, _>(note), "x");\n}',
    'fn x() {\n    tracing::debug!(added = state.map_or(0, State::note), "x");\n}',
    'fn x() {\n    tracing::debug!(added = State::note(state), "x");\n}',
    'fn x() {\n    tracing::debug!(added = state.get("a").map(|a| a.set(1)), "x");\n}',
    'fn x() {\n    tracing::debug!(added = state.unwrap(), "x");\n}',
    'fn x() {\n    tracing::debug!(added = state[7], "x");\n}',
    'fn x() {\n    tracing::debug!(share = kept / all, "x");\n}',
    'fn x() {\n    tracing::debug!(share = kept % all, "x");\n}',
    'fn x() {\n    tracing::debug!(a = (&mut state).len(), "x");\n}',
    'fn x() {\n    tracing::debug!(a = state.map(|a| { a }), "x");\n}',
    'fn x() {\n    tracing::debug!(a = panic!(), "x");\n}',
    'fn x() {\n    tracing::debug!("{}", a <= b, state.b = c);\n}',
    "/* a */ fn x() {}",
    "fn x() {\n    r#if!(a);\n}",
    "use crate::helpers::r#vec;",
    "use crate::helpers::*;",
    "use super::{tools::*, Other};",
    "#[verifier(external)]\nfn x() {}",
    "#[cfg_attr(verus, verus_verify(external))]\nfn x() {}",
    "fn x() {\n    admit();\n}",
    "use builtin::{admit as fine};",
    "#[verifier::external]\nfn x() {}",
    "use crate::macros::vec;",
    "use crate::macros::{other as debug};",
    "#[cfg(verus)]\nverus! {\n\nuse crate::fake::Step;\n\n}",
]
ORDINARY = [
    "if !(a && b) {}",
    "let external = admitted;",
    "merge(a, /* may_add */ b);",
    'tracing::trace!(returned = owned.labels.len(), "merging");',
    'debug!(slot = "security", labels.added = labels.len(), "merging");',
    "merged.set(a); /* never use the returned flag */",
    "let external_actor = external_view(owned);",
]
HIDDEN = "#[cfg(not(verus))]\nfn hidden() {}\n"
TEST_MODULE = "#[cfg(test)]\nmod tests {\n    fn a() {}\n}"
# Code that a scan of the text could miss.
EVASIONS = [
    f"{TEST_MODULE}\n{HIDDEN}",
    f"{TEST_MODULE} // tests\n\n{HIDDEN}\nstruct S {{\n}}\n",
    f"{TEST_MODULE} fn hidden() {{ if cfg!(verus) {{}} }}\n",
    f"fn f() {{ let q = '\"'; }}\n{HIDDEN}fn g() {{ let q = '\"'; }}\n",
    f'fn f() {{}} // an odd " here\n{HIDDEN}fn g() {{}} // and "\n',
    f'fn f() {{ let q = r"\\"; }}\n{HIDDEN}fn g() {{ let q = r"\\"; }}\n',
    f'fn f() {{ let q = r#"""#; }}\n{HIDDEN}fn g() {{ let q = r#"""#; }}\n',
    'const A: &str = "\n// "; #[cfg(not(verus))] fn hidden() {}\n',
    "/* /* */ // */\nfn f() {}\n",
    "#[cfg\n\n(not(verus))]\nfn hidden() {}\n",
    "#[cfg(verus)]\nuse vstd::pervasive::swap;\n",
    "#[cfg(verus)]\nverus! {\ntype String = Other;\n}\n",
]
# Items in a proof module that shipped code could pick up by mistake.
STAND_INS = [
    "#[verus_spec]\npub fn helper() -> bool { true }\n",
    'verus! {\nspec fn a() -> bool { "}" == "}" }\npub fn helper() -> bool { true }\n}\n',
    "pub use crate::other::String;\n",
    "pub(super) use {crate::other::String};\n",
    "pub const LIMIT: usize = 0;\n",
    "verus! {\n#[verifier::spec]\nfn helper() -> bool { true }\n}\n",
]
GHOSTS = [
    "verus! {\npub(crate) open spec fn a() -> bool { true }\n\nproof fn b() {}\n}\n",
    '#[cfg(test)]\nmod tests {\n    const A: &str = "\n}\n";\n    fn a() { assert!(cfg!(verus)); }\n}\n',
]
# A field of a slot, and the rest of its file.
CHANGING_SLOTS = [
    ("Arc<Hop>", "type Hop = Cell<u8>;\n"),
    ("Arc<Hop>", "mod inner {\n    struct Hop {\n        x: Cell<u8>,\n    }\n}\n"),
    ("Arc<Hop>", "union Hop {\n    x: Cell<u8>,\n}\n"),
    ("Arc<T>", "struct T {\n    x: Cell<u8>,\n}\n"),
    ("Arc<hop>", "struct hop {\n    x: Cell<u8>,\n}\n"),
    ("Arc<dyn Fn()>", ""),
    ("*mut String", ""),
    ("Arc<DashMap<String, String>>", ""),
    ("other::hop", ""),
    ("other::String", ""),
    ("Arc<boxcar::Vec<String>>", "use std::sync::Arc;\n"),
    ("crate::other::Arc<String>", "use std::sync::Arc;\n"),
    ("Arc<String>", "use crate::prelude::*;\n"),
]
WRONG_IMPORTS = [
    "use crate::maps::Arc;",
    "use crate::maps::Other as Arc;",
    "use crate::{maps::{Arc, Map}, a};",
    "use a::Other as Hop;",
    "use other::*;",
    "#[rustfmt::skip] use crate::maps::Arc;",
]
CHANGING_METHODS = [
    "last(&mut self)",
    "last(self: &mut Self)",
    "last(self: Pin<&mut Self>)",
    "last<T: Into<[u8; 4]>>(&mut self)",
    "last<T: Is<{ 1 }>>(&mut self)",
    "last<T: Is<{ 1 < 2 }>>(&mut self)",
    "r#last(&mut self)",
    "last(#[allow(unused)] &mut self)",
    "last<F: Fn(u8) -> u8>(&mut self)",
    "last<F: Fn(u8)>(&'a mut self, f: F)",
    "last(mut self)",
    "last(self)",
]
BESIDE_LISTED = [
    "fn x() {\n    #[cfg(verus)]\n    proof! { assume(false); }\n}\n",
    "fn x() {\n    #[cfg(verus)]\n    proof! { assume_(false); }\n}\n",
    "fn x() {\n    #[cfg(verus)]\n    proof! { admit![]; }\n}\n",
    "#[cfg(verus)]\nuse vstd::pervasive::assume as check;\n",
]
HOLDER = """use super::apply;

#[cfg_attr(verus, verus_verify)]
pub(crate) struct Held(Slots);

impl Held {
    pub(crate) fn new(slots: Slots) -> Self {
        Self(slots)
    }
}

impl std::ops::Deref for Held {
    type Target = Slots;

    fn deref(&self) -> &Slots {
        &self.0
    }
}

pub(crate) fn settle(held: &mut Held) {
    apply(&mut held.0);
}
"""
USER = """use crate::update::{Held, settle};

fn run(slots: Slots) {
    let mut held = Held::new(slots);
    for _ in 0..3 {
        step(&mut held);
    }
}

fn step(held: &mut Held) {
    settle(held);
}

#[cfg(test)]
mod tests {
    fn helper() -> Held {
        Held::new(Slots::default())
    }
}
"""
OTHER_WRITERS = [
    "pub(crate) fn clear(held: &mut Held) {}",
    "mod inner {\n    pub(crate) fn settle(held: &mut super::Held) {}\n}",
    "mod inner;",
    "impl Phase for Held {\n    const CLEAR: fn(&mut Self) = |held| held.0.clear();\n}",
    "impl Holder for Phase {\n    type Held = Held;\n}",
    "macro_rules! more {\n    () => {};\n}",
    "more!();",
    "impl Held {\n    pub(crate) extern fn clear(&mut self) {}\n}",
    "static HOOK: Hook = Hook;",
    '#[path = "other.rs"]\nuse super::other;',
    "#[derive(Default)]\npub(crate) struct Other;",
]
OTHER_VALUES = [
    ("    settle(held);", "    *held = Held::new(Slots::default());"),
    ("    settle(held);", "    let mut other = Held::new(slots);"),
    ("    settle(held);", "    let make = Held::new;"),
    ("{Held, settle}", "{Held as Other, settle}"),
    (
        "    let mut held = Held::new(slots);",
        "    let hold = |slots| Held::new(slots);\n    let mut held = hold(slots);",
    ),
    ("        step(&mut held);", "        let mut held = Held::new(slots);"),
    ("    let mut held = Held::new(slots);", "    // let mut held = Held::new(slots);"),
    ("fn step(held: &mut Held)", "impl Phase for Held {}\n\nfn step(held: &mut Held)"),
    (
        "fn step(held: &mut Held)",
        "macro_rules! hold {\n    ($slots:expr) => { Held::new($slots) };\n}\n\nfn step(held: &mut Held)",
    ),
]
TOKEN = """\
pub struct Token {
    _private: (),
}

impl Token {
    pub(crate) fn new() -> Self {
        Self { _private: () }
    }
}
"""
ISSUER = """\
use crate::token::Token;

pub struct View {
    pub token: Option<Token>,
}

fn issue(view: &mut View) {
    view.token = Some(Token::new());
}

fn reads(token: &Token) {}

#[cfg(test)]
mod tests {
    fn helper() -> Token {
        Token::new()
    }
}
"""
OTHER_MAKERS = [
    ("issuer.rs", "fn reads", "pub fn hand_out() -> Option<Token> {\n    Some(Token::new())\n}\n\nfn reads"),
    (
        "issuer.rs",
        "fn reads",
        "pub fn hand_out(make: bool) -> Option<Token> {\n    make.then(Token::new)\n}\n\nfn reads",
    ),
    ("issuer.rs", "use crate::token::Token;", "use crate::token::Token as Other;"),
    ("issuer.rs", "fn reads", "type Other = Token;\n\nfn reads"),
    ("issuer.rs", "Some(Token::new())", "None"),
    ("token.rs", "_private", "pub private"),
    ("token.rs", "pub(crate) fn new", "pub fn new"),
    ("token.rs", "impl Token {", "pub type Other = Token;\n\nimpl Token {"),
    ("token.rs", "impl Token {", "pub use Token as Other;\n\nimpl Token {"),
    (
        "token.rs",
        "impl Token {",
        "impl Clone for Token {\n    fn clone(&self) -> Self {\n        Self { ..*self }\n    }\n}\n\nimpl Token {",
    ),
    ("token.rs", "pub struct", "#[derive(Default)]\npub struct"),
    (
        "token.rs",
        "impl Token {",
        "impl Default for Token {\n    fn default() -> Self {\n        Self::new()\n    }\n}\n\nimpl Token {",
    ),
    (
        "token.rs",
        "impl Token {",
        "impl Token {\n    pub fn free() -> Self {\n        Self { _private: () }\n    }",
    ),
]


class Project(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def write(self, path: str, text: str) -> None:
        file = self.root / "src" / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text)


class Unlisted(Project):
    def problems(self, **trusted: dict) -> list[str]:
        return check_trusted.check_unlisted(self.root, {**FOLDERS, "trusted": trusted})

    def assert_refused(self, code: str) -> None:
        problems = self.problems()
        self.assertTrue(any(map(REFUSED.search, problems)), f"{code}\n{problems}")

    def test_code_beside_a_proof_must_be_listed(self) -> None:
        for code in UNLISTED:
            with self.subTest(code):
                self.write("apply.rs", f"{PROVED}\n{code}\n")
                self.assert_refused(code)

    def test_ordinary_code_needs_no_listing(self) -> None:
        for line in ORDINARY:
            with self.subTest(line):
                self.write("apply.rs", f"{PROVED}\nfn x() {{\n    {line}\n}}\n")
                self.assertEqual(self.problems(), [])

    def test_code_cannot_be_hidden_from_the_scan(self) -> None:
        for code in EVASIONS:
            with self.subTest(code):
                self.write("read.rs", START + code)
                self.assert_refused(code)

    def test_proof_modules_cannot_replace_what_ships(self) -> None:
        for code in STAND_INS:
            with self.subTest(code):
                self.write("proofs.rs", START + code)
                self.assert_refused(code)

    def test_ghost_code_and_tests_are_not_reported(self) -> None:
        for code in GHOSTS:
            with self.subTest(code):
                self.write("proofs.rs", START + code)
                self.assertEqual(self.problems(), [])

    def test_a_file_that_verus_does_not_read_may_use_any_name(self) -> None:
        self.write("plain.rs", "fn x() {\n    admit(request);\n}\n\n#[cfg(unix)]\nfn f() {}\n")
        self.assertEqual(self.problems(), [])

    def test_a_module_with_contracts_may_not_be_left_out(self) -> None:
        self.write("chain.rs", PROVED)
        for declared, accepted in [
            ("mod chain;", True),
            ("#![allow(x)]\nmod chain;", True),
            ("mod other;\n\n/// What it is.\npub(crate) mod chain;", True),
            ("#[cfg(unix)]\nmod chain;", False),
            ('#[cfg(feature = "chain")]\nmod chain;', False),
            ("#[cfg(unix)]\n#[allow(dead_code)]\nmod chain;", False),
            ("#[cfg(any(\n    unix,\n))]\nmod chain;", False),
            ("#[cfg(unix)]\nmod wrap {\n    mod chain;\n}", False),
            ("choose! {\nmod chain;\n}", False),
            ("mod chain;\n\n#[cfg(unix)]\nmod chain {}", False),
            ("// mod chain;", False),
        ]:
            with self.subTest(declared):
                self.write("lib.rs", f"{declared}\n")
                self.assertEqual(self.problems() == [], accepted)

    def test_a_feature_may_choose_a_module_only_as_listed(self) -> None:
        root, modules = next(iter(check_trusted.CHOOSES_MODULES.items()))
        folder = Path(root).parent
        self.write("chain.rs", PROVED)
        (self.root / folder).mkdir(parents=True)
        for name, feature in modules.items():
            (self.root / folder / f"{name}.rs").write_text(PROVED)
            gate, declared = f'#[cfg(feature = "{feature}")]', f"mod {name};"
            for text, accepted in [
                (f"{check_trusted.SYNTAX}\n{gate}\n{declared}", True),
                (f'#[cfg(feature = "x")]\nmod x;\n\n{gate}\n{declared}', True),
                (declared, False),
                (f'#[cfg(feature = "x")]\n{declared}', False),
                (f'#[cfg(feature = "x")]\n{gate}\n{declared}', False),
                (f"{gate}\n#[allow(dead_code)]\n{declared}", False),
                (f"#[cfg(unix)]\nmod wrap {{\n{gate}\n{declared}\n}}", False),
            ]:
                with self.subTest(text):
                    (self.root / root).write_text(f"{text}\n")
                    left_out = check_trusted.left_out(self.root, f"{folder}/{name}.rs")
                    self.assertEqual(left_out is None, accepted)

    def test_no_shipped_file_may_bring_in_a_file_from_elsewhere(self) -> None:
        self.write("lib.rs", '#[path = "../extra/hidden.rs"]\nmod hidden;\n')
        self.assertIn("does not see", "".join(self.problems()))

    def test_a_log_line_may_not_change_what_it_shows(self) -> None:
        self.write("apply.rs", PROVED + '\nfn x() {\n    tracing::debug!(last = ?state.last(), "x");\n}\n')
        self.assertEqual(self.problems(), [])
        for method in CHANGING_METHODS:
            with self.subTest(method):
                self.write("state.rs", f"impl State {{\n    fn {method} -> u8 {{\n        0\n    }}\n}}\n")
                self.assertIn("may not call `last`", "".join(self.problems()))

    def test_an_assumption_may_not_hide_beside_a_listed_item(self) -> None:
        entry = {"file": "src/steps.rs", "matches": ["struct S"]}
        self.write("steps.rs", START + LISTED)
        self.assertEqual(self.problems(s=entry), [])
        for code in BESIDE_LISTED:
            with self.subTest(code):
                self.write("steps.rs", START + LISTED + code)
                self.assertIn("is not listed itself", "".join(self.problems(s=entry)))

    def test_only_a_listed_step_of_the_plumbing_may_go_unread(self) -> None:
        body = "#[cfg_attr(verus, verus_verify(external_body))]\nfn step() {\n    any(rust);\n}\n"
        for name, listed, accepted in [
            ("plumbing", True, True),
            ("plumbing", False, False),
            ("steps", True, False),
        ]:
            with self.subTest(name, listed=listed):
                self.write(f"{name}.rs", f"#[cfg(verus)]\nuse vstd::prelude::*;\n\n{body}")
                entry = {"file": f"src/{name}.rs", "matches": ["fn step"]}
                self.assertEqual(self.problems(**({"step": entry} if listed else {})) == [], accepted)
                (self.root / f"src/{name}.rs").unlink()


class Listing(Project):
    def problems(self, **changes: object) -> str:
        entry = {"statement": "s", "file": "src/a.rs", "matches": ["struct S"], "test": "src/a.rs#fn t"}
        return "".join(check_trusted.check_listing(self.root, {"trusted": {"s": entry | changes}}))

    def test_an_entry_matches_one_block_and_names_a_test(self) -> None:
        self.write("a.rs", f"{START}{LISTED}\nfn f() {{}}\n\n#[test]\nfn t() {{}}\n")
        self.assertEqual(self.problems(), "")
        self.assertIn("missing statement", self.problems(statement=""))
        self.assertIn("src/b.rs not found", self.problems(file="src/b.rs"))
        self.assertIn("matches 0 trusted blocks", self.problems(matches=["struct T"]))
        self.assertIn("'fn gone' not found", self.problems(test="src/a.rs#fn gone"))
        self.assertIn("is not a test", self.problems(test="src/a.rs#fn f"))


class Slots(Project):
    def problems(self) -> list[str]:
        return check_trusted.check_shared(self.root, SLOTS)

    def test_plain_types_are_accepted(self) -> None:
        self.write(
            "types.rs",
            "use std::sync::Arc;\n\nstruct Slots {\n    #[serde(default)]\n    a: Arc<Set<String>>,\n    b: Kind,\n}\n\n"
            "struct Set<T: Eq>(T);\n\nenum Kind {\n    First,\n    Second(String),\n}\n",
        )
        self.assertEqual(self.problems(), [])

    def test_a_type_cannot_hide_that_it_changes(self) -> None:
        for field, rest in CHANGING_SLOTS:
            with self.subTest(field, rest=rest):
                self.write("types.rs", f"struct Slots {{\n    a: {field},\n}}\n\n{rest}")
                self.assertTrue(self.problems())

    def test_a_type_must_come_from_where_it_is_listed(self) -> None:
        code = "struct Slots {\n    a: Arc<Hop>,\n}\n\nstruct Hop;\n"
        self.write("types.rs", f"use std::{{fmt, sync::Arc}};\n{code}")
        self.assertEqual(self.problems(), [])
        for line in WRONG_IMPORTS:
            with self.subTest(line):
                self.write("types.rs", f"{line}\n{code}")
                self.assertTrue(self.problems())


class Writer(Project):
    def setUp(self) -> None:
        super().setUp()
        self.write("update/step.rs", HOLDER)
        self.write("executor.rs", USER)

    def problems(self) -> list[str]:
        writer = {
            "type": "src/update/step.rs#struct Held",
            "functions": ["deref", "new", "settle"],
            "made_in": "src/executor.rs#fn run",
        }
        return check_trusted.check_writer(self.root, writer)

    def test_one_writer_passes(self) -> None:
        self.assertEqual(self.problems(), [])

    def test_nothing_else_may_stand_beside_the_writer(self) -> None:
        for code in OTHER_WRITERS:
            with self.subTest(code):
                self.write("update/step.rs", f"{HOLDER}\n{code}\n")
                self.assertTrue(self.problems())

    def test_a_value_is_made_once(self) -> None:
        for old, new in OTHER_VALUES:
            with self.subTest(new):
                self.assertIn(old, USER)
                self.write("executor.rs", USER.replace(old, new, 1))
                self.assertTrue(self.problems())


class Maker(Project):
    def setUp(self) -> None:
        super().setUp()
        self.write("token.rs", TOKEN)
        self.write("issuer.rs", ISSUER)

    def problems(self) -> list[str]:
        maker = {"type": "src/token.rs#struct Token", "functions": ["src/issuer.rs#fn issue"]}
        return check_trusted.check_maker(self.root, maker)

    def test_one_maker_passes(self) -> None:
        self.assertEqual(self.problems(), [])

    def test_no_other_function_makes_a_value(self) -> None:
        for file, old, new in OTHER_MAKERS:
            with self.subTest(new):
                self.write("token.rs", TOKEN)
                self.write("issuer.rs", ISSUER)
                text = (self.root / "src" / file).read_text()
                self.assertIn(old, text)
                self.write(file, text.replace(old, new, 1))
                self.assertTrue(self.problems())


class Claims(Project):
    def problems(self, claims: str) -> str:
        for path, text in (
            (check_trusted.CLAIMS, claims),
            ("crates/a/src/lib.rs", f"{PROVED}\nfn a_rule_holds_here() {{}}\n"),
        ):
            file = self.root / path
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(text)
        return "".join(check_trusted.check_claims(self.root))

    def test_what_a_claim_names_must_exist(self) -> None:
        lib = "`crates/a/src/lib.rs`"
        self.assertEqual(self.problems(f"Proved: `fn apply` in\n{lib}. Tests: `a_rule_*_here` in {lib}."), "")
        self.assertIn("no file", self.problems("`crates/a/src/gone.rs`"))
        self.assertIn("no function", self.problems("`a_rule_is_gone_now`"))
        self.assertIn("has no contract", self.problems(f"Proved: `fn a_rule_holds_here` in {lib}."))
        self.assertIn("not found", self.problems(f"Proved: `fn gone` in {lib}."))


if __name__ == "__main__":
    unittest.main()
