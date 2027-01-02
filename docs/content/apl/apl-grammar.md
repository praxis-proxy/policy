# APL Grammar

This document defines the accepted grammar for APL (Authorization Policy Layer).
The conformance cases in `crates/ppe-apl-core/tests/conformance/` cover accepted
and rejected forms. A disagreement between this document and the parser is a
defect.

## Contents

- [Where APL appears](#where-apl-appears)
- [Lexical rules](#lexical-rules)
- [Predicates](#predicates)
- [Rules](#rules)
- [Steps](#steps)
- [Field pipelines](#field-pipelines)
- [Invalid forms](#invalid-forms)

---

## Where APL appears

APL has four syntactic positions:

| Position | YAML location | Accepted form |
|---|---|---|
| Rule | an entry in `authorization.pre_invocation:` or `authorization.post_invocation:` | a predicate with an optional action, or an action |
| Step | the same phase lists | a rule, plugin call, taint, delegation, elicitation, PDP call, or step map |
| Stage | a field value in `args:` or `result:` | a pipe-separated field pipeline |
| Condition | `when:` in an `authentication:` entry | a predicate reading only request attributes, or a `{ cel: ... }` map; see [Authentication conditions](#authentication-conditions) |

A phase list can contain both rules and steps. A string entry that begins with a
step verb is parsed as a step; any other string entry is parsed as a rule.

<!-- validate: fragment -->
```yaml
authorization:
  pre_invocation:
    - "require(role.hr)"
    - "run(audit-log)"
  post_invocation:
    - "taint(audit, session)"
args:
  employee_id: "str"
result:
  ssn: "str | redact(!perm.view_ssn)"
```

There is no `apl:` wrapper. An `authorization:` block must contain at least one
entry in `pre_invocation:` or `post_invocation:`. A declared `args:` or
`result:` field must contain at least one stage.

Redaction matches object keys without case sensitivity. A `**` segment is
available in a path containing a `redact` stage: `result: { "**.ssn":
"redact(!perm.view_ssn)" }` covers `ssn` under any nested object or array.
Matching keeps each JSON key intact, including keys containing `.`. If a
recursive path exceeds the depth, match count, or traversal work limit, the
request is denied instead of returning a partly redacted value.
Other field operations retain exact path matching. String values containing
JSON are treated as strings; redact the `text` field or use a PII scanner.

---

## Lexical rules

The EBNF in this document uses `{ X }` for zero or more repetitions, `[ X ]` for
an optional term, and `|` for alternatives. Terms in angle brackets, such as
`<plugin-name>`, are semantic values described with their containing construct.

### Quoted literals

```ebnf
literal    = "'" { character | escape } "'"
           | '"' { character | escape } '"' ;
escape     = "\\" | "\'" | '\"' ;
```

The closing quote must match the opening quote. The other quote character can
appear unescaped, as in `"it's"` and `'say "hi"'`.

Here, `character` is any Unicode character other than a backslash or the quote
that opened the literal.

The only escapes are `\\`, `\'`, and `\"`. Write `regex("\\d+")` to pass
the pattern `\d+` to the regular-expression stage. Escapes such as `\n` and `\t`
are invalid.

### Attribute paths

```ebnf
path       = segment { "." tail } [ subscript ]
             { "." tail [ subscript ] } ;
tail       = [ "$" ] segment ;
segment    = ( letter | "_" ) { letter | digit | "_" } ;
subscript  = "[" ( path | literal ) "]" ;
letter     = "A" | ... | "Z" | "a" | ... | "z" ;
digit      = "0" | ... | "9" ;
```

Identifiers are ASCII. Each path segment is non-empty. A subscript contains a
nested path whose resolved value supplies the lookup key:

```text
data.tenants[subject.tenant].data_region
```

A quoted subscript names one path segment literally, for a key that is not an
identifier, such as a hyphenated header name. This reads the key
`http.request_headers.x-api-key`:

<!-- validate: apl-predicate -->
```apl
exists(http.request_headers['x-api-key'])
```

A quoted subscript cannot be empty or contain `.`, `[`, or `]`, so
`a['b.c']` is invalid; write the nested path `a.b.c` instead. The bag
lowercases header names whatever case the request sent, so a header name under
`http.request_headers` or `http.response_headers` must be written in lowercase.
`['X-Api-Key']` is a parse error.

A host may pass on a header that the request sent under two spellings, such as
`X-Env` and `x-env`. A predicate that reads it, `exists(...)` included, has no
answer, and the phase denies unless another part of the condition settles it. For
`Authorization` that includes `http.authorization.scheme` and
`http.authorization.credentials`. A step or a condition that asks a [decision
point](pdp.md) denies whenever the request carries such a header.

A segment after the first may start with one `$`. These name reserved
framework leaves, such as the provenance of acquired metadata:
`metadata.account.$outcome`. A path cannot start with `$`, and `$` cannot
appear inside a segment or a subscript.

### Numbers

```ebnf
number     = [ "-" ] digit { digit } [ "." digit { digit } ] ;
```

Exponent notation, digit separators, and radix prefixes are not supported.
Digits are required on both sides of a decimal point, so `1.`, `.5`, and `-.5`
are invalid. Leading zeroes are decimal; `007` has the value 7.

### Operators and whitespace

`&` is conjunction, `|` is disjunction, and `!` is negation. `&&` and `||` are
invalid. Whitespace around operators is optional.

`not` is reserved for the `not in` operator. Use `!authenticated`, not
`not authenticated`. An attribute path cannot begin with `not.`.

APL text has no comment syntax. Use YAML comments outside the APL string.

---

## Predicates

```ebnf
predicate     = disjunction ;
disjunction   = conjunction { "|" conjunction } ;
conjunction   = unary { "&" unary } ;
unary         = "!" unary | atom ;
atom          = "(" predicate ")"
              | "require" "(" require_args ")"
              | "exists" "(" path ")"
              | comparison
              | membership
              | path ;
comparison    = path comparison_op operand ;
comparison_op = "==" | "!=" | ">" | ">=" | "<" | "<=" | "contains"
              | "starts_with" ;
operand       = literal | number | "true" | "false" ;
membership    = path [ "not" ] "in" path ;
require_args  = predicate { "," predicate } ;
```

Precedence, from loosest to tightest:

| Level | Operator |
|---|---|
| 1 | `,` inside `require(...)` |
| 2 | `\|` |
| 3 | `&` |
| 4 | `!` |
| 5 | comparisons, `contains`, `starts_with`, `in`, `not in` |

A bare path is for a Boolean. It is true for `true`, and false for `false` and for
an absent attribute. Any other value, such as `"true"`, `1` or `null` in `args`, has no
answer, and the phase denies unless another part of the condition settles it. In a
token claim, `custom` or `data`, an object, `null` and a list that holds an object
count as absent.
`exists(path)` is true when the key is present, regardless of its value. A JSON
`null` or object under `args` or `result` counts as present.

A member name of `args` or `result` may contain `.`: `{"payment.amount": 5}`
is read as `args.payment.amount`. When two fields flatten to the same key, as
in `{"payment": {"amount": 1}, "payment.amount": 5}`, the route denies the call
with `args.ambiguous_key`, or the response with `result.ambiguous_key`. The same
happens when a dotted name reaches beneath a list that holds objects or lists, as in
`{"o": [{"id": "a"}], "o.id": "b"}`, because a rule on `args.o.id` would not see the
`id` in the list.

Each key repeats the names of all objects around its field, so many fields deep inside
objects with long names make many long keys. If all keys of `args` together take more
than 16 MiB, the route denies the call with `args.keys_too_long`. For `result`, it denies
the response with `result.keys_too_long`. The limit covers `args` and `result` only, not
`data`, token claims, `custom`, fetched metadata, MCP annotations or framework
metadata. A field rule also reaches
fields inside lists. A rule that finds more than 100,000 fields denies, and so does one
whose paths would bring those of all rules of the call or response to more than 64 MiB.

A field rule under `args:` or `result:`, and a field op in a `do:` body,
resolve their path through nested objects, so `user.ssn` does not find
`{"user.ssn": "123"}`. Rather than skip a value a predicate reads at that path,
the route denies the call with `args.dotted_field_unreachable`, or the response
with `result.dotted_field_unreachable`, whenever the payload holds the rule's
field under a dotted member name: one key for the whole path, as in
`{"user.ssn": "123"}`, or for part of it, as in `{"user": {"ssn.last4": ...}}`
under `user.ssn.last4`. Arrays along the path and `**` are read as the rule
reads them, so `rows.user.ssn` denies a response with
`{"rows": [{"user.ssn": "123"}]}`. A dotted name the field does not spell,
such as `{"report.pdf": 1}` or `{"api.example.com": "up"}`, is left alone.

The attribute must be on the left of a comparison. The right operand is a
literal, number, or Boolean. Use `in` or `not in` to test a value against an
attribute containing a set:

```text
subject.department in data.restricted_departments
subject.department not in data.allowed_departments
```

`starts_with` tests a string prefix, case-sensitively. Its right operand must
be a string literal, and it is false when the attribute is absent or not a
string. It is an operator only after a path, so an attribute named
`starts_with` still parses:

<!-- validate: apl-predicate -->
```apl
http.authorization.scheme == 'bearer' & http.authorization.credentials starts_with 'sk-oai-'
```

### Comparison types

`==` and `!=` are typed. An argument keeps its JSON type, and `==` is false
between values of different types: a string equals only a string, a Boolean
only a Boolean, and a number only a number. An integer and a float compare by
value, so `args.n == 1` holds for `1.0`. Nothing else is coerced, so
`args.amount == 0` is false for the string `"0"`, `args.amount == "0"` is false
for the number `0`, and `args.flag == true` is false for the string `"true"`.

`!=` is exactly `!(... == ...)`, so it is true across types:
`args.amount != 0` holds for `"0"`. It is also true when the attribute is
absent, where `==` is false.

`<`, `<=`, `>` and `>=` are numeric and coerce. A numeric-looking string on
either side is parsed as a number, because tool arguments often arrive as
strings, so `args.amount > 10000` holds for `"25000"`. A value that is not a
finite number, such as a Boolean, a non-numeric string or `"NaN"`, cannot be
ordered, and the phase denies. An absent attribute makes the comparison false.

A number that is not a 64-bit integer is compared as a 64-bit float, which cannot
tell every whole number from 2^53 on from its neighbors. The phase denies when that
could change the answer, so `args.amount > 9007199254740992` denies for the
string `"9007199254740993.0"`. That also holds for `==` and `!=` when two
numbers may be the same but for rounding, so `args.id == 9007199254740993` denies for
`9007199254740993.0`. JSON numbers with a
decimal point or an exponent are rounded before PPE sees them.

`<`, `<=`, `>` and `>=` deny in more cases. If one side is text or has a decimal point
or an exponent, a 64-bit integer beyond 2^53 on either side denies, even if the answer
is clear. So `args.amount > 10000` denies for the string `"9007199254740993"`, but not
for the number.

`contains` searches a list of plain values. Numbers and Booleans in it are
compared as text, so `args.ids contains "5"` and `args.ids contains 5` both hold for
`[5]`, and for `[5.0]`. A policy that looks for a fraction, or for a number of 2^53 or
more, or -2^53 or less, that is written with a decimal point or an exponent, does not
load. In the `scope:` of an approval step it does load, and the approved call is denied.
Text in a list is compared as it is written, so `5` does not find `"05"` or
`"5.0"`, although `args.id >= 5` reads both as numbers. In `args`, `result`
and fetched `metadata`, a list that holds an object or another list cannot be
searched, and neither can an object or `null`. The phase denies then, so a caller
cannot get past `args.tags contains "secret": deny` by sending `["secret", {}]`. In
`metadata`, that goes for every list that holds something other than strings.
Elsewhere, such as in token claims, `custom` and `data`, such a value counts as
absent. `contains` is false for an absent attribute, and for a string, which is not
a list.

A list in `args` or `result` cannot be searched either when it holds a number of
2^53 or more, or -2^53 or less, that is written with a decimal point or an exponent,
such as `9007199254740993.0` or `1e19`, or a whole number too large for 64 bits. PPE
sees such a number rounded, so it cannot tell which number was sent.

`in` and `not in` read a list the same way, so the phase also denies when
`args.names` is `["alice", {}]` in `subject.id in args.names: deny`. The value on
the left is compared as text too, so `args.id in args.ids` holds for `5`, `5.0` and
`"5"` when the list is `[5]`. If the attribute on the right is a list, the phase denies
when that value is anything else, such as a list, an object, `null`, a fraction, or a
number too large to compare exactly. If it is a single value rather than a list, `in`
is false and `not in` is true.
When either attribute is absent, `in` is false and `not in` is true.

So for the text `"5"`, `args.id == 5` is false, while `args.id >= 5` holds, and so
does `args.id in args.ids` when the list is `[5]`.

The asymmetry matters in an equality-shaped deny rule. An upstream that parses
`"0"` as 0 still receives the call:

<!-- validate: apl-rule -->
```apl
args.account_id == 0: deny
```

Validate the argument's type with an `args:` [field
pipeline](index.md#field-pipelines). `int` accepts only a JSON integer, so the
string `"0"` denies the call:

<!-- validate: route-body -->
```yaml
args:
  account_id: "int"
authorization:
  pre_invocation:
    - "args.account_id == 0: deny"
```

Or write the rule as an allow-list, `require(args.account_id == 7)` or
`args.account_id != 7: deny`, which fails closed on a value of another type.

Prefer an allow-list wherever the caller chooses the value. A deny rule stops only
what it names, and the caller can often send the same thing in another form: `"5"` for
`5`, `"Admin"` for `"admin"`, or `[{"id": 5}]` where the rule reads `args.order.id`.
The field is absent there, so `args.order.id == 5: deny` does not fire, and
`require(args.order.id == 7)` denies.

### Authentication conditions

A `when:` in an `authentication:` entry is a predicate with two restrictions.
It reads only `http.request_headers.*`, `http.authorization.scheme`,
`http.authorization.credentials`, `http.authorization.unverified_jwt_issuer`,
`http.path`, `http.method` and `http.host`, and any other key is a load error
naming it. It is also evaluated strictly. In a rule, a definite operand settles
`&` or `|` even when the other operand cannot be evaluated, so
`http.path == '/health' | http.method > 1` is true for a request to `/health`,
although `http.method > 1` compares a string with a number. In a condition,
every operand is evaluated, any error is the result whatever the order of the
operands, and `!` passes an error through. The error denies the request with
`auth.condition_error`, because a condition chooses which credential to trust.
Reading a header the request carries under two spellings is an error too.

A `when:` may instead be a map naming a decision point, such as
`when: { cel: "'x-api-key' in http.request_headers" }`. The expression is
CEL, not APL, and follows CEL's rules; see [Decision point
conditions](#decision-point-conditions).

A bare string in an `authentication:` list is a resolver name, while in
`authorization:` it is a rule. `run(name)` means the same in both. See
[Choosing a method per
request](../guides/identity-delegation.md#choosing-a-method-per-request).

### `require`

`require(P)` is equivalent to `!P`. Because a rule predicate describes the
condition under which the rule applies, a bare requirement denies when its
predicate is false.

```text
require(role.hr)                  # deny unless role.hr
require(a, b)                     # deny unless both: !(a & b)
require(a | b)                    # deny unless either: !(a | b)
require(!delegated)
require(delegation.actor_subject_id == "agent-a")
require(!delegated | delegation.depth < 3)  # best-effort, see below
require(a) & b                    # equivalent to !a & b
```

> **Warning: `delegation.depth` is informational.** The value counts nested
> `act` claims, which RFC 8693 section 4.1 calls informational only and not to
> be considered in access control decisions. It reflects only what the issuing
> STS chose to nest, so it can understate the real chain and is never
> overstated. A depth limit is a best-effort guard, not a hop limit. Enforce a
> hard limit at the STS that mints the tokens. A direct call has no
> `delegation.depth`, so guard the limit with `!delegated` or it refuses them.

Commas inside `require(...)` are conjunctions and have the lowest precedence.
For example, `require(a, b | c)` is equivalent to `!(a & (b | c))`.

A rule whose entire predicate is `require(...)` can only deny. Consequently,
`require(a): allow` is invalid. When nested in a larger predicate, `require(P)`
has only its ordinary `!P` meaning; `a & require(b): allow` is equivalent to
`a & !b: allow`.

---

## Rules

```ebnf
rule       = predicate [ ":" action ]
           | action ;
action     = "allow"
           | "deny"
           | "deny" "(" literal [ "," literal ] ")" ;
```

A predicate without an action denies. An action without a predicate is
unconditional. The predicate/action separator is the last colon outside quoted
literals, parentheses, and brackets.

`deny('reason')` attaches a reason. `deny('reason', 'code')` attaches both a
reason and a code. Both arguments must be quoted literals.

---

## Steps

String steps have the following forms:

```ebnf
step_string  = rule
             | "run" "(" <plugin-name> ")"
             | "taint" "(" <label> [ "," taint_scopes ] ")"
             | "delegate" "(" <plugin-name> { "," kwarg } ")"
             | elicit_verb "(" <plugin-name> { "," kwarg } ")" ;
taint_scopes = taint_scope | "[" taint_scope { "," taint_scope } "]" ;
taint_scope  = "message" | "session" ;
kwarg        = <key> ":" <value> ;
elicit_verb  = "require_approval" | "confirm" | "require_step_up"
             | "require_attestation" | "request_info" | "require_review" ;
```

`run(name)` invokes a plugin. It is valid both as a step and as a field-pipeline
stage. The plugin name must not be empty.

`taint(label)` attaches a session-scoped label. The label must not be empty. The
optional scope is `message`, `session`, or a list containing those values.

`delegate(...)` takes the plugin name as its first positional argument. Remaining
arguments are `key: value` pairs. Values can be quoted or bare scalars, numbers,
Booleans, or flat lists. Use the YAML map form for nested configuration.

Each elicitation verb takes a plugin name followed by keyword arguments. `from:`
is required. Recognized keywords are `from:`, `channel:`, `purpose:` (or
`prompt:`), `scope:`, `timeout:`, and `on_error:`. Additional keywords are passed
to the plugin as configuration. A `scope:` value is parsed as a predicate when
the request is handled, so an invalid scope produces a runtime denial.

### Step maps

The following steps use YAML maps:

| Key | Form |
|---|---|
| `when:` with `do:` | conditional step; `when:` is a predicate or a [decision point condition](#decision-point-conditions) |
| `sequential:` | ordered group |
| `parallel:` | concurrent group |
| `delegate:` | map form of delegation |
| `restrict:` | backend-candidate constraint |
| `cedar:`, `cel:`, `opa:`, `authzen:`, `nemo:` | built-in PDP call |
| `pdp(name):` | custom PDP call |

The set of map-bodied step keys is closed. A map body is required for delegation,
restriction, and PDP calls. A sequence body under a predicate key is the
multi-effect rule shorthand rather than a step map. `do:` without `when:`, and
`when:` without `do:`, are refused. To run steps on every request, list them
directly or under `sequential:`.

### PDP calls

```ebnf
pdp_key         = builtin_dialect [ "(" <argument> ")" ]
                | "pdp" "(" <custom-dialect-name> ")" ;
builtin_dialect = "cedar" | "cel" | "opa" | "authzen" | "nemo" ;
```

A PDP call is a YAML map whose key is `pdp_key`. A built-in dialect may receive
one quoted or bare argument in parentheses. A custom dialect is named inside
`pdp(...)`; its resolver-specific arguments belong in the body map.

<!-- validate: phase-list -->
```yaml
- opa("hr/deny"):
    on_deny: [deny]
- pdp(workload):
    path: hr/deny
    on_deny: [deny]
```

Custom dialect names are resolved at runtime.

### Decision point conditions

A `when:` whose value is a one-key map is evaluated by the decision point the
key names, and only `cel` evaluates conditions today. The value is the
expression itself, not a map with `expr:`:

<!-- validate: phase-list -->
```yaml
- when: { cel: 'subject.id != "" && args.amount > 1000' }
  do: ["deny('amount needs approval', 'payments.approval')"]
```

CEL is compiled in only when the host enables the `cel` Cargo feature of
`praxis-policy`, which is off by default:

```toml
praxis-policy = { version = "0.10.0", features = ["cel"] }  # or ["builtins"]
```

The config must also have a `- kind: cel` entry under `global.pdp`. The
condition is checked when the config loads: a missing `cel` decision point,
another dialect, or an expression that does not compile fails the load. At
request time, `true` runs the `do:` list, `false` skips it, and anything else
denies, whatever the decision point's `on_error:` says. In `authorization:`
the expression reads everything a `cel:` step reads, including `subject`,
`args` and `llm.request`; in `authentication:` it reads only `http`. Such a
rule cannot nest inside another `do:` list.

---

## Field pipelines

```ebnf
chain          = stage { "|" stage } ;
stage          = type_check
               | transform
               | validator
               | taint_stage
               | scan_stage
               | "run" "(" <plugin-name> ")" ;
type_check     = "str" | "int" | "bool" | "float" | "email" | "url" | "uuid" ;
transform      = "redact" [ "(" predicate ")" ]
               | "mask" "(" <non-negative-integer> ")"
               | "hash"
               | "omit" ;
validator      = "regex" "(" <pattern> ")"
               | "enum" "(" <value> { "," <value> } ")"
               | "len" "(" range ")"
               | range ;
range          = [ scaled_integer ] ".." [ scaled_integer ] ;
scaled_integer = [ "+" | "-" ] digit { digit } [ "k" | "K" | "m" | "M" ] ;
taint_stage    = "taint" "(" <label> [ "," taint_scopes ] ")" ;
scan_stage     = "pii.redact" | "pii.detect" | "injection.scan" ;
```

At least one bound in a range is required. A `k` suffix multiplies a bound by
1,000 and an `m` suffix multiplies it by 1,000,000; suffixes are
case-insensitive. Length bounds must be non-negative.

A pattern or enumeration value may be a quoted literal or a bare value. Quote a
value when it contains delimiters that would otherwise belong to the surrounding
stage.

Stages execute from left to right:

| Category | Stages |
|---|---|
| Type checks | `str`, `int`, `bool`, `float`, `email`, `url`, `uuid` |
| Transforms | `redact`, `redact(P)`, `mask(N)`, `hash`, `omit` |
| Validators | `regex(pattern)`, `enum(a, b, ...)`, `len(range)`, range literals |
| Effects | `taint(label, scope)` |
| Scans | `pii.redact`, `pii.detect`, `injection.scan` |
| Plugin dispatch | `run(name)` |

A plugin reads the message without the edits of the policy. If it writes a new
value, the `mask`, `redact`, `hash` and `pii.redact` stages before it are applied
to that value too, and so is what earlier rules hid or omitted. If a plugin is to
choose the final value, leave those stages out. If it removes the field, the field
stays removed and the later stages do not run. A check before the plugin is for
what the plugin reads, and does not look at what it writes.

The rules of an `args:` or `result:` block run in the order that they are written.
Those of outer layers, such as `global`, run first. A rule that replaces an inherited
one runs at its own place, not at the place of the other.

A field rule reads the fields as the plugins before it left them, also those that
a plugin wrote while it ran for another field or another item of a list. What a
rule hid is hidden again in what plugins write later, also by a `run(plugin)` step
after the last rule. What a rule checked must pass its checks again if a later
plugin changes it: those after the last plugin of the rule, or all of them if it
runs none. Each check sees the value as the rules before it left it, and the
stages before it in its rule, as when the rule ran, and it denies with the same
code and reason. A field that a plugin adds where the rule had found none is not
hidden or checked. Conditions keep reading the request as it came.

An empty stage is invalid, including one created by a leading, trailing, or
doubled `|`.

---

## Invalid forms

| Form | Use instead |
|---|---|
| `a && b` | `a & b` |
| a doubled disjunction operator | `a \| b` |
| `not authenticated` | `!authenticated` |
| `'x' == attribute` | `attribute == 'x'` |
| `attribute == other_attribute` | `attribute in other_attribute` when the right side is a set |
| `require(a): allow` | an explicit predicate whose meaning permits `allow` |
| `plugin(name)` | `run(name)` |
| `validate(name)` | `regex(pattern)` or `run(name)` |
| `result.x \| redact` in a rule list | `result: { x: "redact" }` |
| an empty field pipeline | remove the field entry or supply a stage |
| a leading, trailing, or doubled pipeline `\|` | a chain with a stage on both sides of every `\|` |

---

## Next

- [Effects and Sequencing](effects.md): apply the grammar in ordered policy
  phases.
- [Upgrading APL](../guides/upgrade-apl.md): migrate existing configurations.
- [`crates/ppe-apl-core/tests/conformance/`](../../../crates/ppe-apl-core/tests/conformance/):
  accepted and rejected conformance cases.
