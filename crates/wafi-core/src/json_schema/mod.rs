//! JSON Schema validation (drafts 4, 6, 7, 2019-09 and 2020-12, the last
//! the default), for request and response bodies: schemas compile once
//! into a graph of checks, which instances then go through.
//!
//! - References: `$ref` (to `$id`s, anchors and JSON pointers, resolved
//!   as URIs, RFC 3986), `$dynamicRef`/`$recursiveRef` against the dynamic
//!   scope; other documents come from a loader (files, for policy schemas).
//! - `unevaluatedProperties`/`unevaluatedItems` from the annotations of
//!   the subschemas that passed (tracked only where a schema has them).
//! - `format` is an assertion in drafts 4 to 7 and an annotation after,
//!   as the specification has it; unknown formats pass. Host names follow
//!   IDNA2008 and UTS #46 (`wafi_common::idna`), `regex` is ECMA-262's
//!   syntax (`wafi_common::ecma_regex`).
//! - `pattern` and `patternProperties` use the `regex` crate: matching
//!   takes linear time whatever the pattern (no ReDoS from a schema), and
//!   patterns it cannot run (lookaround, backreferences) refuse the
//!   schema when it loads rather than passing everything.
//! - Numbers are compared exactly, at any size and precision, when
//!   documents are read here ([`Validator::errors_json`],
//!   [`Validator::from_text`]): bodies and schema files are.
//!
//! Validation is on the request path, so the graph is made for going
//! through:
//!
//! - Each node knows the kinds of value (null, string, integer, ...) it
//!   passes whatever they are (it checks only their type, or nothing of
//!   them) and the kinds it may pass at all: a value of the first costs no
//!   call, one of none of the second fails without a look.
//! - [`Validator::errors`] first finds whether the instance is valid
//!   without keeping track of where (the usual answer); only an invalid
//!   one goes through again, reporting, in the schema's order. Unreported,
//!   order is free: an object schema's `properties`, `additionalProperties`
//!   and `required` are one walk of the members, the type first.
//! - Annotations are bit sets of members' and items' places, kept only
//!   below a schema with `unevaluated*`, through the subschemas of the
//!   same value. Without dynamic references, no dynamic scope is kept and
//!   a node that is only a `$ref` is its target.
//! - Checks of the value alone, and the rarer ones, run out of line: every
//!   level of the recursion stays small.
//! - A [`Document`] reads its document (an OpenAPI description, mostly
//!   not schemas) only where its schemas and their references are.
//!
//! Checked against the JSON Schema Test Suite, its optional tests too
//! (`tests` below, where the suite is at hand).

use std::collections::HashMap;
use std::sync::Arc;

use anyhow::{Context, bail, ensure};
use regex::Regex;
mod json;

use json::{Map, cmp_keys, same};
pub use json::{Number, ParseError, Value};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Draft {
    D4,
    D6,
    D7,
    D2019,
    D2020,
}

impl Draft {
    fn from_uri(uri: &str) -> Option<Self> {
        let uri = uri.trim_end_matches('#');
        Some(
            match uri
                .trim_start_matches("https://")
                .trim_start_matches("http://")
            {
                "json-schema.org/draft-04/schema" => Draft::D4,
                "json-schema.org/draft-06/schema" => Draft::D6,
                "json-schema.org/draft-07/schema" => Draft::D7,
                "json-schema.org/draft/2019-09/schema" => Draft::D2019,
                "json-schema.org/draft/2020-12/schema" => Draft::D2020,
                _ => return None,
            },
        )
    }

    fn id_keyword(self) -> &'static str {
        if self == Draft::D4 { "id" } else { "$id" }
    }
}

/// A violation: where in the instance (a JSON pointer) and what.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    pub path: String,
    pub message: String,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// Where other documents come from: the JSON at an absolute URI.
pub type Loader = dyn Fn(&str) -> anyhow::Result<Value>;

/// Files (`file://` URIs) as JSON documents.
pub fn file_loader(uri: &str) -> anyhow::Result<Value> {
    let path = uri
        .strip_prefix("file://")
        .with_context(|| format!("cannot load {uri}: only files can"))?;
    let path = unescape(path).with_context(|| format!("{uri}: bad escapes"))?;
    let text = std::fs::read_to_string(&path).with_context(|| format!("reading {path}"))?;
    Value::parse(&text).with_context(|| format!("{path} is not JSON"))
}

/// A URI part with its %XX escapes decoded.
fn unescape(s: &str) -> anyhow::Result<String> {
    Ok(String::from_utf8(
        wafi_common::percent::decode(s.as_bytes()).into_owned(),
    )?)
}

type NodeId = usize;

#[derive(Debug)]
enum Node {
    Bool(bool),
    Checks {
        resource: usize,
        checks: Vec<Check>,
        /// Has `unevaluated*`: what its subschemas evaluated is tracked.
        unevaluated: bool,
    },
}

#[derive(Clone, Debug)]
enum Type {
    Null,
    Boolean,
    Object,
    Array,
    Number,
    Integer,
    String,
}

#[derive(Clone, Debug)]
enum Format {
    DateTime,
    Date,
    Time,
    Email,
    /// With IDNA2008's rules for A-labels (draft 7 on).
    Hostname {
        idna: bool,
    },
    IdnHostname,
    Ipv4,
    Ipv6,
    Uri,
    UriReference,
    Iri,
    IriReference,
    IdnEmail,
    UriTemplate,
    Uuid,
    Regex,
    JsonPointer,
    RelativeJsonPointer,
    Duration,
}

#[derive(Clone, Debug)]
enum Check {
    Types {
        types: Vec<Type>,
        /// The kinds of value ([`kind`]) they take.
        mask: u8,
    },
    Enum(Vec<Value>),
    Const(Value),
    MultipleOf(Value),
    Maximum(Value, bool /* exclusive */),
    Minimum(Value, bool),
    MaxLength(u64),
    MinLength(u64),
    Pattern(Regex),
    Format(Format),
    /// `contentEncoding: base64` and `contentMediaType: application/json`
    /// (asserted up to draft 7).
    Content {
        base64: bool,
        json: bool,
    },
    /// Items from `from` on (2020-12 `items`, `additionalItems`, the
    /// object form of `items` before).
    Items {
        from: usize,
        schema: NodeId,
    },
    Prefix(Vec<NodeId>),
    Contains {
        schema: NodeId,
        min: u64,
        max: Option<u64>,
        annotates: bool,
    },
    MaxItems(u64),
    MinItems(u64),
    Unique,
    Properties(Vec<(String, NodeId)>),
    PatternProperties(Vec<(Regex, NodeId)>),
    /// For the properties `properties` and `patternProperties` (of the
    /// same object) do not name.
    Additional {
        schema: NodeId,
        named: Vec<String>,
        patterns: Vec<Regex>,
    },
    Required(Vec<String>),
    DependentRequired(Vec<(String, Vec<String>)>),
    DependentSchemas(Vec<(String, NodeId)>),
    PropertyNames(NodeId),
    MaxProperties(u64),
    MinProperties(u64),
    AllOf(Vec<NodeId>),
    AnyOf(Vec<NodeId>),
    OneOf(Vec<NodeId>),
    Not(NodeId),
    If {
        test: NodeId,
        then: Option<NodeId>,
        otherwise: Option<NodeId>,
    },
    Ref(NodeId),
    /// `$dynamicRef` (or `$recursiveRef`, with `name` None): the static
    /// target, and the anchor name looked up in the dynamic scope.
    DynamicRef {
        target: NodeId,
        name: Option<String>,
        recursive: bool,
    },
    UnevaluatedItems(NodeId),
    UnevaluatedProperties(NodeId),
    /// `properties` (with whether each is `required`), and
    /// `additionalProperties` if any, in one walk of the members: what
    /// [`fused`] makes of them where nothing is reported.
    Object {
        props: Vec<(String, NodeId, bool)>,
        /// How many are required.
        required: usize,
        additional: Option<NodeId>,
    },
}

impl Check {
    /// Whether it looks at the value alone (no subschemas).
    fn is_leaf(&self) -> bool {
        matches!(
            self,
            Check::Types { .. }
                | Check::Enum(_)
                | Check::Const(_)
                | Check::MultipleOf(_)
                | Check::Maximum(..)
                | Check::Minimum(..)
                | Check::MaxLength(_)
                | Check::MinLength(_)
                | Check::Pattern(_)
                | Check::Format(_)
                | Check::Content { .. }
                | Check::MaxItems(_)
                | Check::MinItems(_)
                | Check::Unique
                | Check::Required(_)
                | Check::DependentRequired(_)
                | Check::MaxProperties(_)
                | Check::MinProperties(_)
        )
    }

    /// Every subschema node it names.
    fn each_node(&mut self, f: &mut impl FnMut(&mut NodeId)) {
        match self {
            Check::Items { schema, .. }
            | Check::Contains { schema, .. }
            | Check::Additional { schema, .. } => f(schema),
            Check::PropertyNames(id)
            | Check::Not(id)
            | Check::Ref(id)
            | Check::UnevaluatedItems(id)
            | Check::UnevaluatedProperties(id) => f(id),
            Check::DynamicRef { target, .. } => f(target),
            Check::Prefix(ids) | Check::AllOf(ids) | Check::AnyOf(ids) | Check::OneOf(ids) => {
                ids.iter_mut().for_each(f)
            }
            Check::Properties(named) | Check::DependentSchemas(named) => {
                named.iter_mut().for_each(|(_, id)| f(id))
            }
            Check::PatternProperties(patterns) => patterns.iter_mut().for_each(|(_, id)| f(id)),
            Check::Object {
                props, additional, ..
            } => {
                props.iter_mut().for_each(|(_, id, _)| f(id));
                additional.iter_mut().for_each(f);
            }
            Check::If {
                test,
                then,
                otherwise,
            } => {
                f(test);
                then.iter_mut().chain(otherwise).for_each(f);
            }
            _ => {}
        }
    }
}

// Kinds of value, as bits. A number has one to three, each implying the
// one before: the masks of numbers' kinds hold the later ones with each
// (any number: all three), so a mask of several checks is their
// intersection.
const NULL: u8 = 1;
const BOOLEAN: u8 = 2;
const OBJECT: u8 = 4;
const ARRAY: u8 = 8;
const STRING: u8 = 16;
const NUMBER: u8 = 32;
/// An integer by value (drafts 6 on), as written (draft 4).
const INTEGER: u8 = 64;
const INTEGER_LITERAL: u8 = 128;
const ANY: u8 = u8::MAX;

#[inline]
fn kind(v: &Value) -> u8 {
    match v {
        Value::Null => NULL,
        Value::Bool(_) => BOOLEAN,
        Value::Object(_) => OBJECT,
        Value::Array(_) => ARRAY,
        Value::String(_) => STRING,
        Value::Number(n) => {
            NUMBER
                | (if n.is_integer(true) { INTEGER } else { 0 })
                | (if n.is_integer(false) {
                    INTEGER_LITERAL
                } else {
                    0
                })
        }
    }
}

/// By node, the kinds of value it may pass at all: a value of no kind in
/// the mask fails (its type, or an enum, rules it out). Through
/// references, as far as a few rounds get (more kinds is only slower).
fn possible(nodes: &[Node]) -> Vec<u8> {
    let of_value = |v: &Value| match v {
        Value::Number(_) => NUMBER | INTEGER | INTEGER_LITERAL,
        v => kind(v),
    };
    let mut possible = vec![ANY; nodes.len()];
    for _ in 0..4 {
        let mut changed = false;
        for id in (0..nodes.len()).rev() {
            let mask = match &nodes[id] {
                Node::Bool(true) => ANY,
                Node::Bool(false) => 0,
                Node::Checks { checks, .. } => checks.iter().fold(ANY, |mask, check| {
                    mask & match check {
                        Check::Types { mask, .. } => *mask,
                        Check::Enum(values) => values.iter().fold(0, |m, v| m | of_value(v)),
                        Check::Const(value) => of_value(value),
                        Check::Ref(to) => possible[*to],
                        Check::AllOf(ids) => ids.iter().fold(ANY, |m, id| m & possible[*id]),
                        _ => ANY,
                    }
                }),
            };
            changed |= mask != possible[id];
            possible[id] = mask;
        }
        if !changed {
            break;
        }
    }
    possible
}

/// By node, the kinds of value it passes whatever they are (it checks
/// nothing of them, or only their type), and so evaluates nothing of: a
/// value of a kind in the mask (any bit of its kind) passes. Through
/// references, as far as a few rounds get (fewer kinds is only slower).
fn trivial(nodes: &[Node]) -> Vec<u8> {
    let mut trivial = vec![0u8; nodes.len()];
    for _ in 0..4 {
        let mut changed = false;
        // Subschemas mostly come after theirs: last first.
        for id in (0..nodes.len()).rev() {
            let mask = match &nodes[id] {
                Node::Bool(true) => ANY,
                Node::Bool(false) => 0,
                Node::Checks { checks, .. } => checks.iter().fold(ANY, |mask, check| {
                    mask & match check {
                        Check::Types { mask, .. } => *mask,
                        Check::MultipleOf(_) | Check::Maximum(..) | Check::Minimum(..) => {
                            !(NUMBER | INTEGER | INTEGER_LITERAL)
                        }
                        Check::MaxLength(_)
                        | Check::MinLength(_)
                        | Check::Pattern(_)
                        | Check::Format(_)
                        | Check::Content { .. } => !STRING,
                        Check::Prefix(_)
                        | Check::Items { .. }
                        | Check::Contains { .. }
                        | Check::MaxItems(_)
                        | Check::MinItems(_)
                        | Check::Unique
                        | Check::UnevaluatedItems(_) => !ARRAY,
                        Check::Properties(_)
                        | Check::PatternProperties(_)
                        | Check::Additional { .. }
                        | Check::Required(_)
                        | Check::DependentRequired(_)
                        | Check::DependentSchemas(_)
                        | Check::PropertyNames(_)
                        | Check::MaxProperties(_)
                        | Check::MinProperties(_)
                        | Check::UnevaluatedProperties(_)
                        | Check::Object { .. } => !OBJECT,
                        Check::Ref(to) => trivial[*to],
                        Check::AllOf(ids) => ids.iter().fold(ANY, |m, id| m & trivial[*id]),
                        Check::Enum(_)
                        | Check::Const(_)
                        | Check::AnyOf(_)
                        | Check::OneOf(_)
                        | Check::Not(_)
                        | Check::If { .. }
                        | Check::DynamicRef { .. } => 0,
                    }
                }),
            };
            changed |= mask != trivial[id];
            trivial[id] = mask;
        }
        if !changed {
            break;
        }
    }
    trivial
}

/// The checks of an object schema for where nothing is reported (so their
/// order is free) or tracked: `properties` with `additionalProperties`
/// (without `patternProperties`) and `required` (if it names only
/// properties) as one [`Check::Object`], the type first.
fn fused(checks: &[Check]) -> Option<Box<[Check]>> {
    let props = checks.iter().find_map(|c| match c {
        Check::Properties(props) => Some(props),
        _ => None,
    })?;
    let unfusable = |c: &Check| match c {
        Check::PatternProperties(_) => true,
        Check::Additional { patterns, .. } => !patterns.is_empty(),
        _ => false,
    };
    if checks.iter().any(unfusable) {
        return None;
    }
    let additional = checks.iter().find_map(|c| match c {
        Check::Additional { schema, .. } => Some(*schema),
        _ => None,
    });
    let mut required = vec![false; props.len()];
    let names = checks.iter().find_map(|c| match c {
        Check::Required(names) => Some(names),
        _ => None,
    });
    let fuse_required = names.is_some_and(|names| {
        names.iter().all(|n| {
            props
                .binary_search_by(|(k, _)| k.as_str().cmp(n))
                .map(|i| required[i] = true)
                .is_ok()
        })
    });
    if !fuse_required {
        required.fill(false);
    }
    let fused = |c: &Check| match c {
        Check::Properties(_) | Check::Additional { .. } => true,
        Check::Required(_) => fuse_required,
        _ => false,
    };
    // The type first: it rules out most for least.
    let mut fast: Vec<Check> = checks
        .iter()
        .filter(|c| matches!(c, Check::Types { .. }))
        .cloned()
        .collect();
    fast.push(Check::Object {
        required: required.iter().filter(|r| **r).count(),
        props: props
            .iter()
            .zip(required)
            .map(|((name, id), required)| (name.clone(), *id, required))
            .collect(),
        additional,
    });
    fast.extend(
        checks
            .iter()
            .filter(|c| !fused(c) && !matches!(c, Check::Types { .. }))
            .cloned(),
    );
    Some(fast.into_boxed_slice())
}

/// A schema resource (a document, or a subschema with an `$id`).
#[derive(Debug, Default)]
struct Resource {
    /// `$dynamicAnchor`s: name, node.
    dynamic: Vec<(String, NodeId)>,
    /// `$recursiveAnchor: true` at its root.
    recursive: bool,
    root: Option<NodeId>,
}

/// Compiled schemas: the nodes of every schema compiled together.
#[derive(Debug)]
struct Graph {
    nodes: Vec<Node>,
    resources: Vec<Resource>,
    /// Whether any schema has `$dynamicRef` or `$recursiveRef` (the
    /// dynamic scope is tracked only then).
    dynamic: bool,
    /// By node: the kinds of value it passes whatever they are.
    trivial: Vec<u8>,
    /// By node: the kinds of value it may pass (others fail it).
    possible: Vec<u8>,
    /// By node: it has only [`Graph::leaf`] checks.
    leaf: Vec<bool>,
    /// By node: its checks where nothing is reported or tracked, if
    /// [`fused`] makes them fewer.
    fast: Vec<Option<Box<[Check]>>>,
}

/// A compiled schema.
#[derive(Clone, Debug)]
pub struct Validator {
    graph: Arc<Graph>,
    root: NodeId,
}

/// Schemas at several places of one document that is not itself a schema
/// (an OpenAPI description's request bodies), compiled together, so what
/// they share (its components) is compiled once. References resolve
/// within the document, which is read only where they and the schemas are.
pub struct Document<'a> {
    compiler: Compiler<'a>,
    base: String,
}

/// A document of the compiler: read whole (a schema), or read a subtree
/// at a time as its schemas are used (a document that is not one).
enum Doc<'a> {
    Whole(Arc<Value>),
    Parts {
        source: &'a serde_json::Value,
        /// The subtrees read, by pointer.
        parts: HashMap<String, Arc<Value>>,
    },
}

/// Where a subschema is: its document, a JSON pointer in it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Location {
    doc: String,
    pointer: String,
}

/// Values by location: by document, then pointer (looked up without
/// building a [`Location`]).
#[derive(Default)]
struct ByLocation<T>(HashMap<String, HashMap<String, T>>);

impl<T> ByLocation<T> {
    fn insert(&mut self, at: &Location, value: T) {
        self.0
            .entry(at.doc.clone())
            .or_default()
            .insert(at.pointer.clone(), value);
    }

    fn get(&self, doc: &str, pointer: &str) -> Option<&T> {
        self.0.get(doc)?.get(pointer)
    }

    /// Whether `at` is one of the locations or below one.
    fn within(&self, at: &Location) -> bool {
        let Some(pointers) = self.0.get(&at.doc) else {
            return false;
        };
        let mut pointer = at.pointer.as_str();
        loop {
            if pointers.contains_key(pointer) {
                return true;
            }
            match pointer.rfind('/') {
                Some(cut) => pointer = &pointer[..cut],
                None => return false,
            }
        }
    }
}

struct Compiler<'l> {
    loader: Option<&'l Loader>,
    docs: HashMap<String, Doc<'l>>,
    /// Subtrees whose `$id`s and anchors are recorded.
    indexed: ByLocation<()>,
    /// Absolute URIs (no fragment) of resources: their location, draft.
    resources: HashMap<String, (Location, Draft)>,
    /// The locations of schemas with an `$id`, and its URI.
    ids: ByLocation<String>,
    /// (resource URI, anchor name): location.
    anchors: HashMap<(String, String), Location>,
    dynamic_anchors: HashMap<(String, String), Location>,
    compiled: HashMap<Location, NodeId>,
    /// Meta-schemas other than the drafts': their draft, and whether they
    /// have the validation vocabulary.
    metaschemas: HashMap<String, (Draft, bool, bool)>,
    /// Schemas (with all below them) whose meta-schema has no validation
    /// vocabulary.
    no_validation: ByLocation<()>,
    /// Schemas (with all below them) whose meta-schema has the
    /// format-assertion vocabulary.
    format_assertion: ByLocation<()>,
    nodes: Vec<Option<Node>>,
    resource_ids: HashMap<String, usize>,
    out_resources: Vec<Resource>,
    dynamic: bool,
    /// Patterns' regexes.
    regexes: HashMap<String, Regex>,
}

const DEFAULT_BASE: &str = "json-schema:///";

impl<'l> Compiler<'l> {
    fn new(loader: Option<&'l Loader>) -> Compiler<'l> {
        Compiler {
            loader,
            docs: HashMap::new(),
            indexed: ByLocation::default(),
            resources: HashMap::new(),
            ids: ByLocation::default(),
            anchors: HashMap::new(),
            dynamic_anchors: HashMap::new(),
            compiled: HashMap::new(),
            metaschemas: HashMap::new(),
            no_validation: ByLocation::default(),
            format_assertion: ByLocation::default(),
            nodes: Vec::new(),
            resource_ids: HashMap::new(),
            out_resources: Vec::new(),
            dynamic: false,
            regexes: HashMap::new(),
        }
    }

    fn graph(self) -> Arc<Graph> {
        let mut nodes: Vec<Node> = self
            .nodes
            .into_iter()
            .map(|n| n.expect("every node compiled"))
            .collect();
        // Without dynamic references, a node that is only a `$ref` is its
        // target (entering its resource changes nothing).
        if !self.dynamic {
            let target = |id: NodeId| match &nodes[id] {
                Node::Checks {
                    checks,
                    unevaluated: false,
                    ..
                } => match checks.as_slice() {
                    [Check::Ref(to)] => Some(*to),
                    _ => None,
                },
                _ => None,
            };
            let alias: Vec<NodeId> = (0..nodes.len())
                .map(|mut id| {
                    // (A cycle of references stays one.)
                    for _ in 0..32 {
                        match target(id) {
                            Some(to) => id = to,
                            None => break,
                        }
                    }
                    id
                })
                .collect();
            for node in &mut nodes {
                if let Node::Checks { checks, .. } = node {
                    for check in checks {
                        check.each_node(&mut |id| *id = alias[*id]);
                    }
                }
            }
        }
        let trivial = trivial(&nodes);
        let possible = possible(&nodes);
        let leaf = nodes
            .iter()
            .map(|n| matches!(n, Node::Checks { checks, .. } if checks.iter().all(Check::is_leaf)))
            .collect();
        let fast = nodes
            .iter()
            .map(|n| match n {
                Node::Checks {
                    checks,
                    unevaluated: false,
                    ..
                } => fused(checks),
                _ => None,
            })
            .collect();
        Arc::new(Graph {
            nodes,
            resources: self.out_resources,
            dynamic: self.dynamic,
            trivial,
            possible,
            leaf,
            fast,
        })
    }
}

impl Validator {
    /// A schema of no other documents (references within it only).
    pub fn new(schema: &serde_json::Value) -> anyhow::Result<Self> {
        Self::from_value(&Value::from(schema))
    }

    /// As [`Validator::new`], for a schema read exactly ([`Value::parse`]).
    pub fn from_value(schema: &Value) -> anyhow::Result<Self> {
        Self::compile(schema, DEFAULT_BASE, None)
    }

    /// A schema whose relative references resolve against `base` (e.g.
    /// its file's URI) and whose other documents come from `loader`.
    pub fn with_loader(schema: &Value, base: &str, loader: &Loader) -> anyhow::Result<Self> {
        Self::compile(schema, base, Some(loader))
    }

    /// A schema's JSON text, its numbers read exactly, with a base and a
    /// loader as [`Validator::with_loader`].
    pub fn from_text(text: &str, base: &str, loader: &Loader) -> anyhow::Result<Self> {
        let schema = Value::parse(text).context("the schema is not JSON")?;
        Self::compile(&schema, base, Some(loader))
    }

    fn compile(schema: &Value, base: &str, loader: Option<&Loader>) -> anyhow::Result<Self> {
        let mut c = Compiler::new(loader);
        let base = strip_fragment(base).to_string();
        let draft = c.dialect(schema, Draft::D2020);
        c.add_document(&base, Arc::new(schema.clone()), draft, true)?;
        let root = c.node(
            &Location {
                doc: base.clone(),
                pointer: String::new(),
            },
            &base,
            draft,
        )?;
        Ok(Self {
            graph: c.graph(),
            root,
        })
    }

    pub fn is_valid(&self, instance: &Value) -> bool {
        self.graph
            .eval(self.root, instance, &mut Ctx::new(0), false, None)
    }

    /// The violations of a JSON document (its numbers read exactly), or
    /// why it is not JSON.
    pub fn errors_json(&self, json: &[u8], limit: usize) -> Result<Vec<Error>, ParseError> {
        Ok(self.errors(&Value::parse_bytes(json)?, limit))
    }

    /// The first `limit` violations of `instance` (none: valid).
    pub fn errors(&self, instance: &Value, limit: usize) -> Vec<Error> {
        // Valid, the usual: found without keeping track of where.
        if self.is_valid(instance) {
            return Vec::new();
        }
        let mut ctx = Ctx::new(limit.max(1));
        if !self.graph.eval(self.root, instance, &mut ctx, true, None) && ctx.errors.is_empty() {
            ctx.errors.push(Error {
                path: String::new(),
                message: "the instance is not valid".into(),
            });
        }
        ctx.errors.truncate(limit);
        ctx.errors
    }
}

/// A schema added to a [`Document`], until it is finished.
#[derive(Clone, Copy, Debug)]
pub struct Root(NodeId);

impl<'a> Document<'a> {
    pub fn new(doc: &'a serde_json::Value) -> anyhow::Result<Self> {
        let mut compiler = Compiler::new(None);
        let base = DEFAULT_BASE.to_string();
        compiler.docs.insert(
            base.clone(),
            Doc::Parts {
                source: doc,
                parts: HashMap::new(),
            },
        );
        compiler.resources.insert(
            base.clone(),
            (
                Location {
                    doc: base.clone(),
                    pointer: String::new(),
                },
                Draft::D2020,
            ),
        );
        Ok(Self { compiler, base })
    }

    /// The schema at `pointer` (a JSON pointer in the document).
    pub fn add(&mut self, pointer: &str) -> anyhow::Result<Root> {
        let at = Location {
            doc: self.base.clone(),
            pointer: pointer.to_string(),
        };
        ensure!(self.compiler.exists(&at), "no schema at #{pointer}");
        self.compiler.ensure_indexed(&at, Draft::D2020)?;
        let base = self.compiler.base_of(&at);
        Ok(Root(self.compiler.node(&at, &base, Draft::D2020)?))
    }

    /// The validators of the schemas added (by their [`Root`]s).
    pub fn finish(self) -> impl Fn(Root) -> Validator + use<> {
        let graph = self.compiler.graph();
        move |root| Validator {
            graph: graph.clone(),
            root: root.0,
        }
    }
}

fn strip_fragment(uri: &str) -> &str {
    uri.split('#').next().unwrap_or(uri)
}

/// The keywords whose values are subschemas: one, a list, or a map.
fn subschemas(draft: Draft, object: &Map) -> Vec<(String, &Value)> {
    let mut out = Vec::new();
    for (key, value) in object {
        let single = matches!(
            key.as_str(),
            "additionalItems"
                | "additionalProperties"
                | "not"
                | "propertyNames"
                | "contains"
                | "if"
                | "then"
                | "else"
        ) || (draft >= Draft::D2019
            && matches!(
                key.as_str(),
                "unevaluatedItems" | "unevaluatedProperties" | "contentSchema"
            ));
        let list = matches!(key.as_str(), "allOf" | "anyOf" | "oneOf")
            || (draft == Draft::D2020 && key == "prefixItems");
        let map = matches!(
            key.as_str(),
            "properties" | "patternProperties" | "definitions"
        ) || (draft >= Draft::D2019
            && matches!(key.as_str(), "$defs" | "dependentSchemas"));
        if single || (key == "items" && value.is_object() || key == "items" && value.is_boolean()) {
            out.push((format!("/{}", escape(key)), value));
        } else if list || (key == "items" && value.is_array() && draft < Draft::D2020) {
            for (i, v) in value.as_array().into_iter().flatten().enumerate() {
                out.push((format!("/{}/{i}", escape(key)), v));
            }
        } else if map || key == "dependencies" {
            for (name, v) in value.as_object().into_iter().flatten() {
                if v.is_object() || v.is_boolean() {
                    out.push((format!("/{}/{}", escape(key), escape(name)), v));
                }
            }
        }
    }
    out
}

/// A JSON pointer token, escaped.
fn escape(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

impl Compiler<'_> {
    /// A document, its `$id`s and anchors recorded if it is a schema (a
    /// document that is not has its subschemas' recorded as they are used).
    fn add_document(
        &mut self,
        uri: &str,
        doc: Arc<Value>,
        draft: Draft,
        schema: bool,
    ) -> anyhow::Result<()> {
        self.docs.insert(uri.to_string(), Doc::Whole(doc.clone()));
        if schema {
            self.indexed.insert(
                &Location {
                    doc: uri.into(),
                    pointer: String::new(),
                },
                (),
            );
            self.index(uri, &doc, "", uri, draft)?;
        }
        self.resources.entry(uri.to_string()).or_insert((
            Location {
                doc: uri.into(),
                pointer: String::new(),
            },
            draft,
        ));
        Ok(())
    }

    /// Record the resources and anchors of the schema at `pointer`.
    fn index(
        &mut self,
        doc: &str,
        schema: &Value,
        pointer: &str,
        base: &str,
        draft: Draft,
    ) -> anyhow::Result<()> {
        let Some(object) = schema.as_object() else {
            return Ok(());
        };
        let draft = self.dialect(schema, draft);
        let here = Location {
            doc: doc.into(),
            pointer: pointer.into(),
        };
        if let Some(uri) = object.get("$schema").and_then(Value::as_str)
            && let Some((_, validation, formats)) =
                self.metaschemas.get(strip_fragment(uri)).copied()
        {
            if !validation {
                self.no_validation.insert(&here, ());
            }
            if formats {
                self.format_assertion.insert(&here, ());
            }
        }
        let mut base = base.to_string();
        let has_ref = object.contains_key("$ref") && draft <= Draft::D7;
        if !has_ref && let Some(id) = object.get(draft.id_keyword()).and_then(Value::as_str) {
            let uri = resolve(&base, id)?;
            match uri.split_once('#') {
                // A draft 4 to 7 `$id: "#name"`: an anchor.
                Some((resource, name)) if !name.is_empty() && draft <= Draft::D7 => {
                    self.anchors
                        .insert((resource.to_string(), name.to_string()), here.clone());
                }
                _ => {
                    base = strip_fragment(&uri).to_string();
                    self.resources.insert(base.clone(), (here.clone(), draft));
                    self.ids.insert(&here, base.clone());
                }
            }
        }
        if draft >= Draft::D2019 {
            if let Some(name) = object.get("$anchor").and_then(Value::as_str) {
                self.anchors
                    .insert((base.clone(), name.to_string()), here.clone());
            }
            if let Some(name) = object.get("$dynamicAnchor").and_then(Value::as_str)
                && draft == Draft::D2020
            {
                self.anchors
                    .insert((base.clone(), name.to_string()), here.clone());
                self.dynamic_anchors
                    .insert((base.clone(), name.to_string()), here.clone());
            }
        }
        for (suffix, sub) in subschemas(draft, object) {
            self.index(doc, sub, &format!("{pointer}{suffix}"), &base, draft)?;
        }
        Ok(())
    }

    /// The location a reference (absolute, maybe with a fragment) names.
    fn locate(&mut self, uri: &str) -> anyhow::Result<(Location, Draft)> {
        let (resource, fragment) = match uri.split_once('#') {
            Some((r, f)) => (r, f),
            None => (uri, ""),
        };
        if !self.resources.contains_key(resource) {
            let loader = self
                .loader
                .with_context(|| format!("cannot resolve {uri}"))?;
            let doc = loader(resource).with_context(|| format!("cannot resolve {uri}"))?;
            let draft = self.dialect(&doc, Draft::D2020);
            self.add_document(resource, Arc::new(doc), draft, true)?;
        }
        let fragment = unescape(fragment).context("bad escapes in a reference")?;
        if fragment.is_empty() || fragment.starts_with('/') {
            let (at, draft) = self.resources[resource].clone();
            let location = Location {
                doc: at.doc,
                pointer: format!("{}{fragment}", at.pointer),
            };
            ensure!(self.exists(&location), "reference {uri} points at nothing");
            self.ensure_indexed(&location, draft)?;
            Ok((location, draft))
        } else {
            let at = self
                .anchors
                .get(&(resource.to_string(), fragment.clone()))
                .cloned()
                .with_context(|| format!("reference {uri}: no such anchor"))?;
            let draft = self.draft_at(&at);
            Ok((at, draft))
        }
    }

    /// Record the `$id`s and anchors of the subschema at `at`, unless it is
    /// in a subtree recorded already.
    fn ensure_indexed(&mut self, at: &Location, draft: Draft) -> anyhow::Result<()> {
        if self.indexed.within(at) {
            return Ok(());
        }
        self.indexed.insert(at, ());
        let (doc, rest) = self.at(at).context("schema location missing")?;
        let schema = doc.pointer(&rest).context("schema location missing")?;
        let base = self.base_of(at);
        self.index(&at.doc, schema, &at.pointer, &base, draft)
    }

    /// The value at a location: a document or subtree read, and the
    /// pointer in it (reading the subtree there if need be).
    fn at(&mut self, at: &Location) -> Option<(Arc<Value>, String)> {
        match self.docs.get_mut(&at.doc)? {
            Doc::Whole(doc) => Some((doc.clone(), at.pointer.clone())),
            Doc::Parts { source, parts } => {
                // In a subtree read already?
                let mut pointer = at.pointer.as_str();
                loop {
                    if let Some(part) = parts.get(pointer) {
                        return Some((part.clone(), at.pointer[pointer.len()..].to_string()));
                    }
                    match pointer.rfind('/') {
                        Some(cut) => pointer = &pointer[..cut],
                        None => break,
                    }
                }
                let part = Arc::new(Value::from(json::serde_pointer(source, &at.pointer)?));
                parts.insert(at.pointer.clone(), part.clone());
                Some((part, String::new()))
            }
        }
    }

    /// Whether there is a value at a location.
    fn exists(&self, at: &Location) -> bool {
        match self.docs.get(&at.doc) {
            Some(Doc::Whole(doc)) => doc.pointer(&at.pointer).is_some(),
            Some(Doc::Parts { source, .. }) => json::serde_pointer(source, &at.pointer).is_some(),
            None => false,
        }
    }

    /// The draft in effect at a location (its resource's).
    fn draft_at(&self, at: &Location) -> Draft {
        self.resources
            .values()
            .filter(|(l, _)| l.doc == at.doc && at.pointer.starts_with(&l.pointer))
            .max_by_key(|(l, _)| l.pointer.len())
            .map_or(Draft::D2020, |(_, d)| *d)
    }

    fn resource_id(&mut self, uri: &str) -> usize {
        if let Some(id) = self.resource_ids.get(uri) {
            return *id;
        }
        self.out_resources.push(Resource::default());
        let id = self.out_resources.len() - 1;
        self.resource_ids.insert(uri.into(), id);
        id
    }

    /// The node of the subschema at `at`, compiled once.
    fn node(&mut self, at: &Location, base: &str, draft: Draft) -> anyhow::Result<NodeId> {
        if let Some(id) = self.compiled.get(at) {
            return Ok(*id);
        }
        let id = self.nodes.len();
        self.nodes.push(None);
        self.compiled.insert(at.clone(), id);
        let (doc, rest) = self.at(at).context("schema location missing")?;
        let schema = doc.pointer(&rest).context("schema location missing")?;
        let node = self
            .build(schema, at, base, draft, id)
            .with_context(|| format!("schema at #{}", at.pointer))?;
        self.nodes[id] = Some(node);
        Ok(id)
    }

    fn build(
        &mut self,
        schema: &Value,
        at: &Location,
        base: &str,
        draft: Draft,
        id: NodeId,
    ) -> anyhow::Result<Node> {
        let object = match schema {
            // (Draft 4 allows booleans only for additionalProperties and
            // additionalItems; they mean the same everywhere.)
            Value::Bool(b) => return Ok(Node::Bool(*b)),
            Value::Object(o) => o,
            _ => bail!("a schema must be an object or a boolean"),
        };
        let draft = self.dialect(schema, draft);
        let validation = !self.no_validation.within(at);
        let assert_formats = draft <= Draft::D7 || self.format_assertion.within(at);
        let mut base = base.to_string();
        let only_ref = object.contains_key("$ref") && draft <= Draft::D7;
        if !only_ref && let Some(own) = object.get(draft.id_keyword()).and_then(Value::as_str) {
            let uri = resolve(&base, own)?;
            if !(draft <= Draft::D7 && uri.split_once('#').is_some_and(|(_, f)| !f.is_empty())) {
                base = strip_fragment(&uri).to_string();
            }
        }
        let resource = self.resource_id(&base);
        if self.out_resources[resource].root.is_none()
            && self.resources.get(&base).is_some_and(|(l, _)| l == at)
        {
            self.out_resources[resource].root = Some(id);
            if draft == Draft::D2019 && object.get("$recursiveAnchor") == Some(&Value::Bool(true)) {
                self.out_resources[resource].recursive = true;
            }
        }
        if draft == Draft::D2020
            && let Some(name) = object.get("$dynamicAnchor").and_then(Value::as_str)
        {
            self.out_resources[resource]
                .dynamic
                .push((name.to_string(), id));
        }
        let sub = |c: &mut Self, suffix: &str| -> anyhow::Result<NodeId> {
            let at = Location {
                doc: at.doc.clone(),
                pointer: format!("{}{suffix}", at.pointer),
            };
            c.node(&at, &base, draft)
        };
        let mut checks = Vec::new();
        let number = |v: &Value, key: &str| -> anyhow::Result<Value> {
            ensure!(v.is_number(), "{key} must be a number");
            Ok(v.clone())
        };
        let count = |v: &Value, key: &str| -> anyhow::Result<u64> {
            v.as_u64()
                .or_else(|| {
                    v.as_f64()
                        .filter(|f| *f >= 0.0 && f.fract() == 0.0)
                        .map(|f| f as u64)
                })
                .with_context(|| format!("{key} must be a non-negative integer"))
        };
        let strings = |v: &Value, key: &str| -> anyhow::Result<Vec<String>> {
            v.as_array()
                .with_context(|| format!("{key} must be an array of strings"))?
                .iter()
                .map(|s| {
                    s.as_str()
                        .map(str::to_string)
                        .with_context(|| format!("{key} must be an array of strings"))
                })
                .collect()
        };
        if let Some(target) = object.get("$ref") {
            let target = target.as_str().context("$ref must be a string")?;
            let uri = resolve(&base, target)?;
            let (location, target_draft) = self.locate(&uri)?;
            let target_base = self.base_of(&location);
            let node = self.node(&location, &target_base, target_draft)?;
            checks.push(Check::Ref(node));
            if only_ref {
                return Ok(Node::Checks {
                    resource,
                    checks,
                    unevaluated: false,
                });
            }
        }
        if draft == Draft::D2020
            && let Some(target) = object.get("$dynamicRef")
        {
            let target = target.as_str().context("$dynamicRef must be a string")?;
            let uri = resolve(&base, target)?;
            let (location, target_draft) = self.locate(&uri)?;
            let target_base = self.base_of(&location);
            let node = self.node(&location, &target_base, target_draft)?;
            // Dynamic only if the static target is a dynamic anchor of the
            // name (in its own resource).
            let resource = self
                .ids
                .get(&location.doc, &location.pointer)
                .cloned()
                .unwrap_or(target_base);
            let name = uri.split_once('#').map(|(_, f)| f.to_string()).filter(|f| {
                !f.is_empty()
                    && !f.starts_with('/')
                    && self
                        .dynamic_anchors
                        .contains_key(&(resource.clone(), f.clone()))
            });
            checks.push(Check::DynamicRef {
                target: node,
                name,
                recursive: false,
            });
            self.dynamic = true;
        }
        if draft == Draft::D2019
            && let Some(target) = object.get("$recursiveRef")
        {
            let target = target.as_str().context("$recursiveRef must be a string")?;
            let uri = resolve(&base, target)?;
            let (location, target_draft) = self.locate(&uri)?;
            let target_base = self.base_of(&location);
            let node = self.node(&location, &target_base, target_draft)?;
            checks.push(Check::DynamicRef {
                target: node,
                name: None,
                recursive: true,
            });
            self.dynamic = true;
        }
        for (key, value) in object {
            let validation_keyword = matches!(
                key.as_str(),
                "type"
                    | "enum"
                    | "const"
                    | "multipleOf"
                    | "maximum"
                    | "exclusiveMaximum"
                    | "minimum"
                    | "exclusiveMinimum"
                    | "maxLength"
                    | "minLength"
                    | "pattern"
                    | "maxItems"
                    | "minItems"
                    | "uniqueItems"
                    | "maxProperties"
                    | "minProperties"
                    | "required"
                    | "dependentRequired"
            );
            if validation_keyword && !validation {
                continue;
            }
            match key.as_str() {
                "type" => {
                    let names: Vec<&str> = match value {
                        Value::String(s) => vec![s.as_str()],
                        Value::Array(a) => a
                            .iter()
                            .map(|v| v.as_str().context("type must name types"))
                            .collect::<anyhow::Result<_>>()?,
                        _ => bail!("type must be a string or an array"),
                    };
                    let types: Vec<Type> = names
                        .iter()
                        .map(|n| {
                            Ok(match *n {
                                "null" => Type::Null,
                                "boolean" => Type::Boolean,
                                "object" => Type::Object,
                                "array" => Type::Array,
                                "number" => Type::Number,
                                "integer" => Type::Integer,
                                "string" => Type::String,
                                other => bail!("unknown type {other}"),
                            })
                        })
                        .collect::<anyhow::Result<_>>()?;
                    let mask = types.iter().fold(0, |m, t| {
                        m | match t {
                            Type::Null => NULL,
                            Type::Boolean => BOOLEAN,
                            Type::Object => OBJECT,
                            Type::Array => ARRAY,
                            Type::Number => NUMBER | INTEGER | INTEGER_LITERAL,
                            Type::String => STRING,
                            // 1.0 is an integer from draft 6 on.
                            Type::Integer if draft >= Draft::D6 => INTEGER | INTEGER_LITERAL,
                            Type::Integer => INTEGER_LITERAL,
                        }
                    });
                    checks.push(Check::Types { types, mask });
                }
                "enum" => checks.push(Check::Enum(
                    value.as_array().context("enum must be an array")?.clone(),
                )),
                "const" if draft >= Draft::D6 => checks.push(Check::Const(value.clone())),
                "multipleOf" => {
                    ensure!(
                        matches!(value, Value::Number(m) if m.is_positive()),
                        "multipleOf must be positive"
                    );
                    checks.push(Check::MultipleOf(value.clone()));
                }
                "maximum" => {
                    let exclusive = draft == Draft::D4
                        && object.get("exclusiveMaximum") == Some(&Value::Bool(true));
                    checks.push(Check::Maximum(number(value, key)?, exclusive));
                }
                "minimum" => {
                    let exclusive = draft == Draft::D4
                        && object.get("exclusiveMinimum") == Some(&Value::Bool(true));
                    checks.push(Check::Minimum(number(value, key)?, exclusive));
                }
                "exclusiveMaximum" if draft >= Draft::D6 => {
                    checks.push(Check::Maximum(number(value, key)?, true))
                }
                "exclusiveMinimum" if draft >= Draft::D6 => {
                    checks.push(Check::Minimum(number(value, key)?, true))
                }
                "maxLength" => checks.push(Check::MaxLength(count(value, key)?)),
                "minLength" => checks.push(Check::MinLength(count(value, key)?)),
                "pattern" => checks.push(Check::Pattern(
                    self.pattern(value.as_str().context("pattern must be a string")?)?,
                )),
                "format" if assert_formats => {
                    if let Some(format) =
                        format(value.as_str().context("format must be a string")?, draft)
                    {
                        checks.push(Check::Format(format));
                    }
                }
                "items" => match value {
                    Value::Array(list) if draft < Draft::D2020 => {
                        let nodes = (0..list.len())
                            .map(|i| sub(self, &format!("/items/{i}")))
                            .collect::<anyhow::Result<Vec<_>>>()?;
                        let len = nodes.len();
                        checks.push(Check::Prefix(nodes));
                        if let Some(additional) = object.get("additionalItems") {
                            let _ = additional;
                            checks.push(Check::Items {
                                from: len,
                                schema: sub(self, "/additionalItems")?,
                            });
                        }
                    }
                    _ => {
                        let from = if draft == Draft::D2020 {
                            object
                                .get("prefixItems")
                                .and_then(Value::as_array)
                                .map_or(0, Vec::len)
                        } else {
                            0
                        };
                        checks.push(Check::Items {
                            from,
                            schema: sub(self, "/items")?,
                        });
                    }
                },
                "prefixItems" if draft == Draft::D2020 => {
                    let list = value.as_array().context("prefixItems must be an array")?;
                    let nodes = (0..list.len())
                        .map(|i| sub(self, &format!("/prefixItems/{i}")))
                        .collect::<anyhow::Result<Vec<_>>>()?;
                    checks.push(Check::Prefix(nodes));
                }
                "contains" if draft >= Draft::D6 => {
                    let (min, max) = if draft >= Draft::D2019 {
                        (
                            object
                                .get("minContains")
                                .map(|v| count(v, "minContains"))
                                .transpose()?
                                .unwrap_or(1),
                            object
                                .get("maxContains")
                                .map(|v| count(v, "maxContains"))
                                .transpose()?,
                        )
                    } else {
                        (1, None)
                    };
                    checks.push(Check::Contains {
                        schema: sub(self, "/contains")?,
                        min,
                        max,
                        annotates: draft == Draft::D2020,
                    });
                }
                "contentEncoding" | "contentMediaType" if draft <= Draft::D7 => {
                    let base64 = object
                        .get("contentEncoding")
                        .and_then(Value::as_str)
                        .is_some_and(|e| e.eq_ignore_ascii_case("base64"));
                    let json = object
                        .get("contentMediaType")
                        .and_then(Value::as_str)
                        .is_some_and(|m| m.eq_ignore_ascii_case("application/json"));
                    // Once, for whichever of the two comes first.
                    if (base64 || json)
                        && !checks.iter().any(|c| matches!(c, Check::Content { .. }))
                    {
                        checks.push(Check::Content { base64, json });
                    }
                }
                "maxItems" => checks.push(Check::MaxItems(count(value, key)?)),
                "minItems" => checks.push(Check::MinItems(count(value, key)?)),
                "uniqueItems" => {
                    if value.as_bool().context("uniqueItems must be a boolean")? {
                        checks.push(Check::Unique);
                    }
                }
                "properties" => {
                    let map = value.as_object().context("properties must be an object")?;
                    let nodes = map
                        .keys()
                        .map(|name| {
                            Ok((
                                name.clone(),
                                sub(self, &format!("/properties/{}", escape(name)))?,
                            ))
                        })
                        .collect::<anyhow::Result<Vec<_>>>()?;
                    checks.push(Check::Properties(nodes));
                }
                "patternProperties" => {
                    let map = value
                        .as_object()
                        .context("patternProperties must be an object")?;
                    let nodes = map
                        .keys()
                        .map(|p| {
                            Ok((
                                self.pattern(p)?,
                                sub(self, &format!("/patternProperties/{}", escape(p)))?,
                            ))
                        })
                        .collect::<anyhow::Result<Vec<_>>>()?;
                    checks.push(Check::PatternProperties(nodes));
                }
                "additionalProperties" => {
                    let named = object
                        .get("properties")
                        .and_then(Value::as_object)
                        .map(|m| m.keys().cloned().collect())
                        .unwrap_or_default();
                    let patterns = object
                        .get("patternProperties")
                        .and_then(Value::as_object)
                        .map(|m| {
                            m.keys()
                                .map(|p| self.pattern(p))
                                .collect::<anyhow::Result<Vec<_>>>()
                        })
                        .transpose()?
                        .unwrap_or_default();
                    checks.push(Check::Additional {
                        schema: sub(self, "/additionalProperties")?,
                        named,
                        patterns,
                    });
                }
                "required" if draft >= Draft::D4 => {
                    checks.push(Check::Required(strings(value, key)?))
                }
                "dependentRequired" if draft >= Draft::D2019 => {
                    let map = value
                        .as_object()
                        .context("dependentRequired must be an object")?;
                    let deps = map
                        .iter()
                        .map(|(k, v)| Ok((k.clone(), strings(v, key)?)))
                        .collect::<anyhow::Result<_>>()?;
                    checks.push(Check::DependentRequired(deps));
                }
                "dependentSchemas" if draft >= Draft::D2019 => {
                    let map = value
                        .as_object()
                        .context("dependentSchemas must be an object")?;
                    let deps = map
                        .keys()
                        .map(|k| {
                            Ok((
                                k.clone(),
                                sub(self, &format!("/dependentSchemas/{}", escape(k)))?,
                            ))
                        })
                        .collect::<anyhow::Result<_>>()?;
                    checks.push(Check::DependentSchemas(deps));
                }
                // (Kept after draft 7, which split it in two, as implementations
                // may: it only adds checks.)
                "dependencies" => {
                    let map = value
                        .as_object()
                        .context("dependencies must be an object")?;
                    let mut required = Vec::new();
                    let mut schemas = Vec::new();
                    for (k, v) in map {
                        if v.is_array() {
                            required.push((k.clone(), strings(v, key)?));
                        } else {
                            schemas.push((
                                k.clone(),
                                sub(self, &format!("/dependencies/{}", escape(k)))?,
                            ));
                        }
                    }
                    checks.push(Check::DependentRequired(required));
                    checks.push(Check::DependentSchemas(schemas));
                }
                "propertyNames" if draft >= Draft::D6 => {
                    checks.push(Check::PropertyNames(sub(self, "/propertyNames")?))
                }
                "maxProperties" => checks.push(Check::MaxProperties(count(value, key)?)),
                "minProperties" => checks.push(Check::MinProperties(count(value, key)?)),
                "allOf" | "anyOf" | "oneOf" => {
                    let list = value
                        .as_array()
                        .filter(|l| !l.is_empty())
                        .with_context(|| format!("{key} must be a non-empty array"))?;
                    let nodes = (0..list.len())
                        .map(|i| sub(self, &format!("/{key}/{i}")))
                        .collect::<anyhow::Result<Vec<_>>>()?;
                    checks.push(match key.as_str() {
                        "allOf" => Check::AllOf(nodes),
                        "anyOf" => Check::AnyOf(nodes),
                        _ => Check::OneOf(nodes),
                    });
                }
                "not" => checks.push(Check::Not(sub(self, "/not")?)),
                "if" if draft >= Draft::D7 => {
                    let then = object.get("then").map(|_| sub(self, "/then")).transpose()?;
                    let otherwise = object.get("else").map(|_| sub(self, "/else")).transpose()?;
                    checks.push(Check::If {
                        test: sub(self, "/if")?,
                        then,
                        otherwise,
                    });
                }
                "unevaluatedItems" if draft >= Draft::D2019 => {
                    checks.push(Check::UnevaluatedItems(sub(self, "/unevaluatedItems")?));
                }
                "unevaluatedProperties" if draft >= Draft::D2019 => {
                    checks.push(Check::UnevaluatedProperties(sub(
                        self,
                        "/unevaluatedProperties",
                    )?));
                }
                // Compile the definitions too, so their errors show at load.
                "$defs" | "definitions" => {
                    for name in value
                        .as_object()
                        .into_iter()
                        .flatten()
                        .map(|(k, _)| k.clone())
                        .collect::<Vec<_>>()
                    {
                        sub(self, &format!("/{key}/{}", escape(&name)))?;
                    }
                }
                _ => {}
            }
        }
        // Unevaluated keywords last: they see what the others evaluated.
        let unevaluated = |c: &Check| {
            matches!(
                c,
                Check::UnevaluatedItems(_) | Check::UnevaluatedProperties(_)
            )
        };
        checks.sort_by_key(unevaluated);
        Ok(Node::Checks {
            resource,
            unevaluated: checks.iter().any(unevaluated),
            checks,
        })
    }

    /// The draft of a schema: its `$schema`'s (a draft's, or a custom
    /// meta-schema's, loaded), else `inherited`.
    fn dialect(&mut self, schema: &Value, inherited: Draft) -> Draft {
        let Some(uri) = schema.get("$schema").and_then(Value::as_str) else {
            return inherited;
        };
        if let Some(draft) = Draft::from_uri(uri) {
            return draft;
        }
        self.metaschema(uri, 0)
            .map_or(inherited, |(draft, ..)| draft)
    }

    /// A custom meta-schema's draft, whether it has the validation
    /// vocabulary (none listed: it has all of its draft's) and the
    /// format-assertion one.
    fn metaschema(&mut self, uri: &str, depth: usize) -> Option<(Draft, bool, bool)> {
        let uri = strip_fragment(uri).to_string();
        if let Some(known) = self.metaschemas.get(&uri) {
            return Some(*known);
        }
        if depth > 4 {
            return None;
        }
        let doc = (self.loader?)(&uri).ok()?;
        let draft = match doc.get("$schema").and_then(Value::as_str) {
            Some(parent) => Draft::from_uri(parent)
                .or_else(|| self.metaschema(parent, depth + 1).map(|(d, ..)| d))?,
            None => Draft::D2020,
        };
        let vocabularies = doc.get("$vocabulary").and_then(Value::as_object);
        let validation =
            vocabularies.is_none_or(|v| v.keys().any(|v| v.ends_with("/vocab/validation")));
        let formats =
            vocabularies.is_some_and(|v| v.keys().any(|v| v.ends_with("/vocab/format-assertion")));
        self.metaschemas.insert(uri, (draft, validation, formats));
        Some((draft, validation, formats))
    }

    /// The base URI a location's own `$id` resolves against: that of the
    /// innermost resource around it (not counting itself), else its
    /// document's.
    fn base_of(&self, at: &Location) -> String {
        if let Some(ids) = self.ids.0.get(&at.doc) {
            let mut pointer = at.pointer.as_str();
            while let Some(cut) = pointer.rfind('/') {
                pointer = &pointer[..cut];
                if let Some(uri) = ids.get(pointer) {
                    return uri.clone();
                }
            }
        }
        at.doc.clone()
    }
}

impl Compiler<'_> {
    /// A pattern's regex, built once however often it is used.
    fn pattern(&mut self, p: &str) -> anyhow::Result<Regex> {
        if let Some(re) = self.regexes.get(p) {
            return Ok(re.clone());
        }
        let re = regex::RegexBuilder::new(&ecma(p))
            .size_limit(1 << 20)
            .build()
            .with_context(|| {
                format!("pattern {p:?} is not supported (the regex crate's syntax, no lookaround)")
            })?;
        self.regexes.insert(p.to_string(), re.clone());
        Ok(re)
    }
}

/// An ECMA-262 pattern (the dialect of JSON Schema) in the regex crate's
/// syntax: `\d`, `\w` and `\s` as ECMA-262 defines them (ASCII digits and
/// word characters; its whitespace set), `.` not matching line
/// terminators, and `[`, `&`, `~` literal in a class (they are set
/// operators in the regex crate's classes).
fn ecma(pattern: &str) -> String {
    const SPACE: &str = "\\t\\n\\x0B\\x0C\\r \\x{A0}\\x{1680}\\x{2000}-\\x{200A}\\x{2028}\\x{2029}\\x{202F}\\x{205F}\\x{3000}\\x{FEFF}";
    let mut out = String::with_capacity(pattern.len() + 16);
    let mut chars = pattern.chars().peekable();
    let mut in_class = false;
    let mut class_start = false;
    while let Some(c) = chars.next() {
        let first = std::mem::take(&mut class_start);
        match c {
            '\\' => {
                let Some(e) = chars.next() else {
                    out.push('\\');
                    break;
                };
                let (set, negated) = match e {
                    'd' | 'D' => ("0-9", e == 'D'),
                    'w' | 'W' => ("A-Za-z0-9_", e == 'W'),
                    's' | 'S' => (SPACE, e == 'S'),
                    _ => {
                        out.push('\\');
                        out.push(e);
                        continue;
                    }
                };
                // In a class, a nested class (a union in the regex crate).
                out.push_str(&format!("[{}{set}]", if negated { "^" } else { "" }));
            }
            '.' if !in_class => out.push_str("[^\\n\\r\\x{2028}\\x{2029}]"),
            '[' if !in_class => {
                in_class = true;
                class_start = true;
                out.push('[');
                if chars.peek() == Some(&'^') {
                    out.push(chars.next().expect("peeked"));
                    class_start = true;
                }
            }
            '[' | '&' | '~' if in_class => {
                out.push('\\');
                out.push(c);
            }
            ']' if in_class && !first => {
                in_class = false;
                out.push(']');
            }
            _ => out.push(c),
        }
    }
    out
}

fn format(name: &str, draft: Draft) -> Option<Format> {
    Some(match name {
        "date-time" => Format::DateTime,
        "date" => Format::Date,
        "time" => Format::Time,
        "email" => Format::Email,
        "hostname" => Format::Hostname {
            idna: draft >= Draft::D7,
        },
        "idn-hostname" => Format::IdnHostname,
        "ipv4" => Format::Ipv4,
        "ipv6" => Format::Ipv6,
        "uri" => Format::Uri,
        "uri-reference" => Format::UriReference,
        "iri" => Format::Iri,
        "iri-reference" => Format::IriReference,
        "idn-email" => Format::IdnEmail,
        "uri-template" => Format::UriTemplate,
        "uuid" => Format::Uuid,
        "regex" => Format::Regex,
        "json-pointer" => Format::JsonPointer,
        "relative-json-pointer" => Format::RelativeJsonPointer,
        "duration" => Format::Duration,
        _ => return None,
    })
}

// ---- URIs (RFC 3986, section 5) ----

struct Parts<'a> {
    scheme: Option<&'a str>,
    authority: Option<&'a str>,
    path: &'a str,
    query: Option<&'a str>,
    fragment: Option<&'a str>,
}

fn parse_uri(uri: &str) -> Parts<'_> {
    let (rest, fragment) = match uri.split_once('#') {
        Some((r, f)) => (r, Some(f)),
        None => (uri, None),
    };
    let (rest, query) = match rest.split_once('?') {
        Some((r, q)) => (r, Some(q)),
        None => (rest, None),
    };
    let (scheme, rest) = match rest.find(':') {
        Some(i)
            if i > 0
                && rest[..i]
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphabetic())
                && rest[..i]
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c)) =>
        {
            (Some(&rest[..i]), &rest[i + 1..])
        }
        _ => (None, rest),
    };
    let (authority, path) = match rest.strip_prefix("//") {
        Some(r) => {
            let end = r.find('/').unwrap_or(r.len());
            (Some(&r[..end]), &r[end..])
        }
        None => (None, rest),
    };
    Parts {
        scheme,
        authority,
        path,
        query,
        fragment,
    }
}

fn remove_dots(path: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    let segments: Vec<&str> = path.split('/').collect();
    for (i, s) in segments.iter().enumerate() {
        match *s {
            "." => {
                if i + 1 == segments.len() {
                    out.push("");
                }
            }
            ".." => {
                if out.len() > 1 || (out.len() == 1 && !out[0].is_empty()) {
                    out.pop();
                }
                if i + 1 == segments.len() {
                    out.push("");
                }
            }
            s => out.push(s),
        }
    }
    let joined = out.join("/");
    if path.starts_with('/') && !joined.starts_with('/') {
        format!("/{joined}")
    } else {
        joined
    }
}

/// `reference` resolved against `base` (absolute).
pub fn resolve(base: &str, reference: &str) -> anyhow::Result<String> {
    let r = parse_uri(reference);
    let b = parse_uri(base);
    let (scheme, authority, path, query);
    if r.scheme.is_some() {
        (scheme, authority, path, query) = (r.scheme, r.authority, remove_dots(r.path), r.query);
    } else {
        scheme = b.scheme;
        ensure!(scheme.is_some(), "base URI {base} is not absolute");
        if r.authority.is_some() {
            (authority, path, query) = (r.authority, remove_dots(r.path), r.query);
        } else {
            authority = b.authority;
            if r.path.is_empty() {
                path = b.path.to_string();
                query = r.query.or(b.query);
            } else {
                path = if r.path.starts_with('/') {
                    remove_dots(r.path)
                } else if b.authority.is_some() && b.path.is_empty() {
                    remove_dots(&format!("/{}", r.path))
                } else {
                    let dir = b.path.rfind('/').map_or("", |i| &b.path[..=i]);
                    remove_dots(&format!("{dir}{}", r.path))
                };
                query = r.query;
            }
        }
    }
    let mut out = format!("{}:", scheme.expect("absolute"));
    if let Some(a) = authority {
        out.push_str("//");
        out.push_str(a);
    }
    out.push_str(&path);
    if let Some(q) = query {
        out.push('?');
        out.push_str(q);
    }
    if let Some(f) = r.fragment {
        out.push('#');
        out.push_str(f);
    }
    Ok(out)
}

// ---- Validation ----

/// A step of the path to a value in the instance.
#[derive(Clone, Copy)]
enum Seg<'v> {
    Key(&'v str),
    Index(usize),
}

struct Ctx<'v> {
    /// The dynamic scope: resources entered, outermost first (kept only
    /// when the graph has dynamic references).
    scope: Vec<usize>,
    /// Where in the instance (kept only while reporting).
    path: Vec<Seg<'v>>,
    errors: Vec<Error>,
    limit: usize,
}

impl Ctx<'_> {
    fn new(limit: usize) -> Self {
        Ctx {
            scope: Vec::new(),
            path: Vec::new(),
            errors: Vec::new(),
            limit,
        }
    }

    /// Records a failure (its message made only then, out of line: the
    /// checks stay small).
    #[inline]
    fn fail(&mut self, report: bool, message: &dyn Fn() -> String) {
        if report && self.errors.len() < self.limit {
            self.record(message());
        }
    }

    #[cold]
    #[inline(never)]
    fn record(&mut self, message: String) {
        let mut path = String::new();
        for seg in &self.path {
            path.push('/');
            match seg {
                Seg::Key(k) => path.push_str(&escape(k)),
                Seg::Index(i) => path.push_str(&i.to_string()),
            }
        }
        self.errors.push(Error { path, message });
    }

    fn full(&self) -> bool {
        self.errors.len() >= self.limit
    }
}

/// A set of places (of an object's members, an array's items): the
/// first 64 in a word, the rest allocated.
#[derive(Default)]
struct Places(u64, Vec<u64>);

impl Places {
    fn insert(&mut self, i: usize) {
        if i < 64 {
            self.0 |= 1 << i;
            return;
        }
        let word = i / 64 - 1;
        if self.1.len() <= word {
            self.1.resize(word + 1, 0);
        }
        self.1[word] |= 1 << (i % 64);
    }

    fn contains(&self, i: usize) -> bool {
        if i < 64 {
            return self.0 & (1 << i) != 0;
        }
        self.1
            .get(i / 64 - 1)
            .is_some_and(|w| w & (1 << (i % 64)) != 0)
    }

    fn extend(&mut self, other: Places) {
        self.0 |= other.0;
        if self.1.len() < other.1.len() {
            self.1.resize(other.1.len(), 0);
        }
        for (w, o) in self.1.iter_mut().zip(other.1) {
            *w |= o;
        }
    }
}

/// What subschemas that passed evaluated (for `unevaluated*`): members
/// and items by place. Tracked only below a schema that has them, through
/// the subschemas of the same instance (`allOf`, `$ref`, ...).
#[derive(Default)]
struct Eval {
    all_props: bool,
    props: Places,
    all_items: bool,
    items: Places,
}

impl Eval {
    fn merge(&mut self, other: Eval) {
        self.all_props |= other.all_props;
        self.all_items |= other.all_items;
        self.props.extend(other.props);
        self.items.extend(other.items);
    }
}

fn short(v: &Value) -> String {
    let s = v.to_string();
    if s.len() > 60 {
        format!("{}…", &s[..s.floor_char_boundary(60)])
    } else {
        s
    }
}

/// JSON equality, numbers by value (1 equals 1.0).
fn equal(a: &Value, b: &Value) -> bool {
    a == b
}

/// The places of the names both sorted lists have (an object's members,
/// a schema's names), in order; the longer list is searched, not walked.
struct Common<'a, T> {
    a: &'a [(String, Value)],
    b: &'a [(String, T)],
    i: usize,
    j: usize,
    /// Which side to search (by halving) past a smaller name.
    search_a: bool,
    search_b: bool,
}

impl<'a, T> Common<'a, T> {
    fn new(a: &'a [(String, Value)], b: &'a [(String, T)]) -> Self {
        Common {
            a,
            b,
            i: 0,
            j: 0,
            search_a: a.len() > 8 * b.len(),
            search_b: b.len() > 8 * a.len(),
        }
    }
}

impl<T> Iterator for Common<'_, T> {
    type Item = (usize, usize);

    fn next(&mut self) -> Option<(usize, usize)> {
        use std::cmp::Ordering::*;
        while let (Some((ka, _)), Some((kb, _))) = (self.a.get(self.i), self.b.get(self.j)) {
            match cmp_keys(ka, kb) {
                Equal => {
                    self.i += 1;
                    self.j += 1;
                    return Some((self.i - 1, self.j - 1));
                }
                Less if self.search_a => {
                    self.i += self.a[self.i..].partition_point(|(k, _)| cmp_keys(k, kb).is_lt());
                }
                Less => self.i += 1,
                Greater if self.search_b => {
                    self.j += self.b[self.j..].partition_point(|(k, _)| cmp_keys(k, ka).is_lt());
                }
                Greater => self.j += 1,
            }
        }
        None
    }
}

impl Graph {
    /// Whether `instance` passes node `id`; with `report`, failures are
    /// recorded (up to the limit); with `eval`, what it evaluated is added
    /// there. Kinds of value a node passes whatever they are (`trivial`)
    /// cost no call.
    #[inline(always)]
    fn eval<'v>(
        &self,
        id: NodeId,
        instance: &'v Value,
        ctx: &mut Ctx<'v>,
        report: bool,
        eval: Option<&mut Eval>,
    ) -> bool {
        let kind = kind(instance);
        if self.trivial[id] & kind != 0 {
            return true;
        }
        // (Failing without a look is for when nothing is reported.)
        if !report && self.possible[id] & kind == 0 {
            return false;
        }
        if self.leaf[id] {
            return self.leaves(id, instance, ctx, report);
        }
        self.node(id, instance, ctx, report, eval)
    }

    fn node<'v>(
        &self,
        id: NodeId,
        instance: &'v Value,
        ctx: &mut Ctx<'v>,
        report: bool,
        eval: Option<&mut Eval>,
    ) -> bool {
        let (resource, checks, unevaluated) = match &self.nodes[id] {
            Node::Bool(true) => return true,
            Node::Bool(false) => {
                ctx.fail(report, &|| {
                    format!("{} is not allowed here", short(instance))
                });
                return false;
            }
            Node::Checks {
                resource,
                checks,
                unevaluated,
            } => (*resource, checks, *unevaluated),
        };
        if unevaluated && eval.is_none() {
            return self.tracked(id, instance, ctx, report, None);
        }
        let checks = match &self.fast[id] {
            Some(fast) if !report && eval.is_none() => fast,
            _ => checks.as_slice(),
        };
        let entered = self.dynamic && ctx.scope.last() != Some(&resource);
        if entered {
            ctx.scope.push(resource);
        }
        let mut eval = eval;
        let mut valid = true;
        for check in checks {
            if !self.check(check, instance, ctx, report, eval.as_deref_mut()) {
                valid = false;
                if !report || ctx.full() {
                    break;
                }
            }
        }
        if entered {
            ctx.scope.pop();
        }
        valid
    }

    /// [`Graph::eval`], tracking what it evaluates: into `parent` if it
    /// passes, or for the node's own `unevaluated*` (out of line, so the
    /// usual recursion carries no [`Eval`]).
    #[inline(never)]
    fn tracked<'v>(
        &self,
        id: NodeId,
        instance: &'v Value,
        ctx: &mut Ctx<'v>,
        report: bool,
        parent: Option<&mut Eval>,
    ) -> bool {
        let mut e = Eval::default();
        let passed = self.node(id, instance, ctx, report, Some(&mut e));
        if passed && let Some(parent) = parent {
            parent.merge(e);
        }
        passed
    }

    /// A subschema of a value inside the instance (at `seg`): its
    /// annotations are that value's, not the instance's.
    #[inline(always)]
    fn child<'v>(
        &self,
        id: NodeId,
        value: &'v Value,
        seg: Seg<'v>,
        ctx: &mut Ctx<'v>,
        report: bool,
    ) -> bool {
        if !report {
            return self.eval(id, value, ctx, false, None);
        }
        ctx.path.push(seg);
        let passed = self.eval(id, value, ctx, true, None);
        ctx.path.pop();
        passed
    }

    /// A subschema of the instance itself: its annotations merged when it
    /// passed (if they are tracked).
    #[inline(always)]
    fn sub<'v>(
        &self,
        id: NodeId,
        instance: &'v Value,
        ctx: &mut Ctx<'v>,
        report: bool,
        eval: Option<&mut Eval>,
    ) -> bool {
        match eval {
            Some(parent) if self.trivial[id] & kind(instance) == 0 => {
                self.tracked(id, instance, ctx, report, Some(parent))
            }
            _ => self.eval(id, instance, ctx, report, None),
        }
    }

    fn check<'v>(
        &self,
        check: &Check,
        instance: &'v Value,
        ctx: &mut Ctx<'v>,
        report: bool,
        mut eval: Option<&mut Eval>,
    ) -> bool {
        match check {
            Check::Prefix(nodes) => {
                let Value::Array(items) = instance else {
                    return true;
                };
                let mut ok = true;
                for (i, (node, item)) in nodes.iter().zip(items).enumerate() {
                    if self.child(*node, item, Seg::Index(i), ctx, report) {
                        if let Some(e) = eval.as_deref_mut() {
                            e.items.insert(i);
                        }
                    } else {
                        ok = false;
                        if !report || ctx.full() {
                            break;
                        }
                    }
                }
                ok
            }
            Check::Items { from, schema } => {
                let Value::Array(items) = instance else {
                    return true;
                };
                let mut ok = true;
                let trivial = self.trivial[*schema];
                if trivial == ANY {
                    // (`true`, `{}`)
                } else {
                    for (i, item) in items.iter().enumerate().skip(*from) {
                        if trivial & kind(item) == 0
                            && !self.child(*schema, item, Seg::Index(i), ctx, report)
                        {
                            ok = false;
                            if !report || ctx.full() {
                                break;
                            }
                        }
                    }
                }
                if ok && let Some(e) = eval {
                    e.all_items = true;
                }
                ok
            }
            Check::Properties(nodes) => {
                let Value::Object(map) = instance else {
                    return true;
                };
                let members = map.members();
                let mut ok = true;
                for (at, n) in Common::new(members, nodes) {
                    let (name, value) = &members[at];
                    if self.child(nodes[n].1, value, Seg::Key(name), ctx, report) {
                        if let Some(e) = eval.as_deref_mut() {
                            e.props.insert(at);
                        }
                    } else {
                        ok = false;
                        if !report || ctx.full() {
                            break;
                        }
                    }
                }
                ok
            }
            Check::Additional {
                schema,
                named,
                patterns,
            } => {
                let Value::Object(map) = instance else {
                    return true;
                };
                let mut ok = true;
                // `named` is sorted, as the members are: one walk.
                let mut j = 0;
                let search = named.len() > 8 * map.len();
                for (name, value) in map {
                    if search {
                        j += named[j..].partition_point(|n| cmp_keys(n, name).is_lt());
                    } else {
                        while named.get(j).is_some_and(|n| cmp_keys(n, name).is_lt()) {
                            j += 1;
                        }
                    }
                    if named
                        .get(j)
                        .is_some_and(|n| same(n.as_bytes(), name.as_bytes()))
                        || patterns.iter().any(|p| p.is_match(name))
                    {
                        continue;
                    }
                    if !self.eval(*schema, value, ctx, false, None) {
                        if matches!(self.nodes[*schema], Node::Bool(false)) {
                            ctx.fail(report, &|| {
                                format!("additional property {name:?} is not allowed")
                            });
                        } else {
                            self.child(*schema, value, Seg::Key(name), ctx, report);
                        }
                        ok = false;
                        if !report || ctx.full() {
                            break;
                        }
                    }
                }
                if ok && let Some(e) = eval {
                    e.all_props = true;
                }
                ok
            }
            Check::Object {
                props,
                required,
                additional,
            } => {
                let Value::Object(map) = instance else {
                    return true;
                };
                // Both in key order: one walk.
                let search = props.len() > 8 * map.len();
                let (mut j, mut found) = (0, 0);
                for (name, value) in map {
                    if search {
                        j += props[j..].partition_point(|(n, ..)| cmp_keys(n, name).is_lt());
                    } else {
                        while props
                            .get(j)
                            .is_some_and(|(n, ..)| cmp_keys(n, name).is_lt())
                        {
                            j += 1;
                        }
                    }
                    let schema = match props.get(j) {
                        Some((n, id, is_required)) if same(n.as_bytes(), name.as_bytes()) => {
                            found += usize::from(*is_required);
                            *id
                        }
                        _ => match additional {
                            Some(id) => *id,
                            None => continue,
                        },
                    };
                    if !self.eval(schema, value, ctx, false, None) {
                        return false;
                    }
                }
                found == *required
            }
            Check::AllOf(nodes) => {
                let mut ok = true;
                for node in nodes {
                    if !self.sub(*node, instance, ctx, report, eval.as_deref_mut()) {
                        ok = false;
                        if !report || ctx.full() {
                            break;
                        }
                    }
                }
                ok
            }
            Check::AnyOf(nodes) => {
                let mut ok = false;
                for node in nodes {
                    // Every passing branch counts for annotations.
                    if self.sub(*node, instance, ctx, false, eval.as_deref_mut()) {
                        ok = true;
                        if eval.is_none() {
                            break;
                        }
                    }
                }
                if !ok {
                    ctx.fail(report, &|| {
                        format!("{} is not valid under any of the schemas", short(instance))
                    });
                }
                ok
            }
            Check::OneOf(nodes) => {
                let passed = match eval {
                    Some(e) => self.one_of_tracked(nodes, instance, ctx, e),
                    None => {
                        let mut passed = 0;
                        for node in nodes {
                            if self.eval(*node, instance, ctx, false, None) {
                                passed += 1;
                                if passed > 1 {
                                    break;
                                }
                            }
                        }
                        passed
                    }
                };
                match passed {
                    1 => true,
                    0 => {
                        ctx.fail(report, &|| {
                            format!("{} is not valid under any of the schemas", short(instance))
                        });
                        false
                    }
                    _ => {
                        ctx.fail(report, &|| {
                            format!(
                                "{} is valid under more than one of the schemas",
                                short(instance)
                            )
                        });
                        false
                    }
                }
            }
            Check::Ref(node) => self.sub(*node, instance, ctx, report, eval),
            Check::If {
                test,
                then,
                otherwise,
            } => {
                if self.sub(*test, instance, ctx, false, eval.as_deref_mut()) {
                    then.is_none_or(|t| self.sub(t, instance, ctx, report, eval))
                } else {
                    otherwise.is_none_or(|e| self.sub(e, instance, ctx, report, eval))
                }
            }
            Check::Contains { .. }
            | Check::PatternProperties(_)
            | Check::DependentSchemas(_)
            | Check::PropertyNames(_)
            | Check::Not(_)
            | Check::DynamicRef { .. }
            | Check::UnevaluatedItems(_)
            | Check::UnevaluatedProperties(_) => self.rare(check, instance, ctx, report, eval),
            _ => self.leaf_call(check, instance, ctx, report),
        }
    }

    /// How many of `nodes` pass (counting to two), the annotations of the
    /// one that does added to `eval`.
    #[inline(never)]
    fn one_of_tracked<'v>(
        &self,
        nodes: &[NodeId],
        instance: &'v Value,
        ctx: &mut Ctx<'v>,
        eval: &mut Eval,
    ) -> usize {
        let mut passed = 0;
        let mut kept = Eval::default();
        for node in nodes {
            let mut e = Eval::default();
            if self.eval(*node, instance, ctx, false, Some(&mut e)) {
                passed += 1;
                kept = e;
                if passed > 1 {
                    break;
                }
            }
        }
        if passed == 1 {
            eval.merge(kept);
        }
        passed
    }

    /// The less used checks with subschemas, out of line (as
    /// [`Graph::leaf`]).
    #[inline(never)]
    fn rare<'v>(
        &self,
        check: &Check,
        instance: &'v Value,
        ctx: &mut Ctx<'v>,
        report: bool,
        mut eval: Option<&mut Eval>,
    ) -> bool {
        match check {
            Check::Contains {
                schema,
                min,
                max,
                annotates,
            } => {
                let Value::Array(items) = instance else {
                    return true;
                };
                let mut matched = 0u64;
                for (i, item) in items.iter().enumerate() {
                    if self.eval(*schema, item, ctx, false, None) {
                        matched += 1;
                        if *annotates && let Some(e) = eval.as_deref_mut() {
                            e.items.insert(i);
                        }
                    }
                }
                let ok = matched >= *min && max.is_none_or(|m| matched <= m);
                if !ok {
                    ctx.fail(report, &|| {
                        format!(
                            "{matched} items match `contains` (wanted {min}{})",
                            max.map_or(String::new(), |m| format!(" to {m}"))
                        )
                    });
                }
                ok
            }
            Check::PatternProperties(nodes) => {
                let Value::Object(map) = instance else {
                    return true;
                };
                let mut ok = true;
                for (at, (name, value)) in map.iter().enumerate() {
                    for (re, node) in nodes {
                        if !re.is_match(name) {
                            continue;
                        }
                        if self.child(*node, value, Seg::Key(name), ctx, report) {
                            if let Some(e) = eval.as_deref_mut() {
                                e.props.insert(at);
                            }
                        } else {
                            ok = false;
                            if !report || ctx.full() {
                                return false;
                            }
                        }
                    }
                }
                ok
            }
            Check::DependentSchemas(deps) => {
                let Value::Object(map) = instance else {
                    return true;
                };
                let mut ok = true;
                for (name, node) in deps {
                    if map.contains_key(name)
                        && !self.sub(*node, instance, ctx, report, eval.as_deref_mut())
                    {
                        ok = false;
                        if !report || ctx.full() {
                            break;
                        }
                    }
                }
                ok
            }
            Check::PropertyNames(node) => {
                let Value::Object(map) = instance else {
                    return true;
                };
                // The names as values, checked in the same dynamic scope.
                let names: Vec<Value> = map.keys().map(|k| Value::String(k.clone())).collect();
                let mut inner = Ctx::new(0);
                inner.scope = std::mem::take(&mut ctx.scope);
                let mut ok = true;
                for name in &names {
                    if !self.eval(*node, name, &mut inner, false, None) {
                        let name = name.as_str().expect("a name");
                        ctx.fail(report, &|| format!("property name {name:?} is not allowed"));
                        ok = false;
                        if !report || ctx.full() {
                            break;
                        }
                    }
                }
                ctx.scope = inner.scope;
                ok
            }
            Check::Not(node) => {
                let ok = !self.eval(*node, instance, ctx, false, None);
                if !ok {
                    ctx.fail(report, &|| {
                        format!(
                            "{} should not be valid under the `not` schema",
                            short(instance)
                        )
                    });
                }
                ok
            }
            Check::DynamicRef {
                target,
                name,
                recursive,
            } => {
                let mut node = *target;
                if *recursive {
                    // $recursiveRef: if the target's resource has
                    // $recursiveAnchor, the outermost such resource in scope.
                    if self
                        .resource_of(*target)
                        .is_some_and(|r| self.resources[r].recursive)
                        && let Some(outer) =
                            ctx.scope.iter().find(|r| self.resources[**r].recursive)
                        && let Some(root) = self.resources[*outer].root
                    {
                        node = root;
                    }
                } else if let Some(name) = name
                    && let Some(found) = ctx.scope.iter().find_map(|r| {
                        self.resources[*r]
                            .dynamic
                            .iter()
                            .find(|(n, _)| n == name)
                            .map(|(_, id)| *id)
                    })
                {
                    node = found;
                }
                self.sub(node, instance, ctx, report, eval)
            }
            Check::UnevaluatedItems(node) => {
                let Value::Array(items) = instance else {
                    return true;
                };
                let e = eval.expect("tracked where unevaluated* is");
                if e.all_items {
                    return true;
                }
                let mut ok = true;
                for (i, item) in items.iter().enumerate() {
                    if e.items.contains(i) {
                        continue;
                    }
                    if !self.child(*node, item, Seg::Index(i), ctx, report) {
                        ok = false;
                        if !report || ctx.full() {
                            break;
                        }
                    }
                }
                if ok {
                    e.all_items = true;
                }
                ok
            }
            Check::UnevaluatedProperties(node) => {
                let Value::Object(map) = instance else {
                    return true;
                };
                let e = eval.expect("tracked where unevaluated* is");
                if e.all_props {
                    return true;
                }
                let mut ok = true;
                for (at, (name, value)) in map.iter().enumerate() {
                    if e.props.contains(at) {
                        continue;
                    }
                    if !self.eval(*node, value, ctx, false, None) {
                        ctx.fail(report, &|| {
                            format!("unevaluated property {name:?} is not allowed")
                        });
                        ok = false;
                        if !report || ctx.full() {
                            break;
                        }
                    }
                }
                if ok {
                    e.all_props = true;
                }
                ok
            }
            _ => unreachable!("not a rare check"),
        }
    }

    /// A node of [`Graph::leaf`] checks only.
    #[inline(never)]
    fn leaves(&self, id: NodeId, instance: &Value, ctx: &mut Ctx<'_>, report: bool) -> bool {
        let Node::Checks { checks, .. } = &self.nodes[id] else {
            unreachable!("a node of checks")
        };
        let mut valid = true;
        for check in checks {
            if !self.leaf(check, instance, ctx, report) {
                valid = false;
                if !report || ctx.full() {
                    break;
                }
            }
        }
        valid
    }

    #[inline(never)]
    fn leaf_call(&self, check: &Check, instance: &Value, ctx: &mut Ctx<'_>, report: bool) -> bool {
        self.leaf(check, instance, ctx, report)
    }

    /// The checks of a value alone (no subschemas), out of line: they
    /// would make every level of [`Graph::eval`]'s recursion bigger.
    #[inline(always)]
    fn leaf(&self, check: &Check, instance: &Value, ctx: &mut Ctx<'_>, report: bool) -> bool {
        match check {
            Check::Types { types, mask } => {
                let ok = mask & kind(instance) != 0;
                if !ok {
                    ctx.fail(report, &|| {
                        let names: Vec<&str> = types
                            .iter()
                            .map(|t| match t {
                                Type::Null => "null",
                                Type::Boolean => "boolean",
                                Type::Object => "object",
                                Type::Array => "array",
                                Type::Number => "number",
                                Type::Integer => "integer",
                                Type::String => "string",
                            })
                            .collect();
                        format!("{} is not of type {}", short(instance), names.join(" or "))
                    });
                }
                ok
            }
            Check::Enum(values) => {
                let ok = match instance {
                    // Strings, the usual: lengths first.
                    Value::String(s) => values
                        .iter()
                        .any(|v| matches!(v, Value::String(t) if same(t.as_bytes(), s.as_bytes()))),
                    _ => values.iter().any(|v| equal(v, instance)),
                };
                if !ok {
                    ctx.fail(report, &|| {
                        format!("{} is not one of the allowed values", short(instance))
                    });
                }
                ok
            }
            Check::Const(value) => {
                let ok = equal(value, instance);
                if !ok {
                    ctx.fail(report, &|| {
                        format!("{} is not {}", short(instance), short(value))
                    });
                }
                ok
            }
            Check::Maximum(limit, exclusive) | Check::Minimum(limit, exclusive) => {
                let (Value::Number(n), Value::Number(l)) = (instance, limit) else {
                    return true;
                };
                let max = matches!(check, Check::Maximum(..));
                let ok = match n.cmp_value(l) {
                    std::cmp::Ordering::Equal => !exclusive,
                    std::cmp::Ordering::Less => max,
                    std::cmp::Ordering::Greater => !max,
                };
                if !ok {
                    let relation = match (max, exclusive) {
                        (true, false) => "at most",
                        (true, true) => "less than",
                        (false, false) => "at least",
                        (false, true) => "greater than",
                    };
                    ctx.fail(report, &|| format!("{n} is not {relation} {l}"));
                }
                ok
            }
            Check::MaxLength(n) | Check::MinLength(n) => {
                let Value::String(s) = instance else {
                    return true;
                };
                // No more characters than bytes.
                let len = || s.chars().count() as u64;
                let (ok, what) = if matches!(check, Check::MaxLength(_)) {
                    (s.len() as u64 <= *n || len() <= *n, "longer")
                } else {
                    (s.len() as u64 >= *n && len() >= *n, "shorter")
                };
                if !ok {
                    ctx.fail(report, &|| {
                        format!("{} is {what} than {n} characters", short(instance))
                    });
                }
                ok
            }
            Check::MaxItems(n) | Check::MinItems(n) => {
                let Value::Array(items) = instance else {
                    return true;
                };
                let len = items.len() as u64;
                let (ok, what) = if matches!(check, Check::MaxItems(_)) {
                    (len <= *n, "more")
                } else {
                    (len >= *n, "fewer")
                };
                if !ok {
                    ctx.fail(report, &|| format!("{len} items, {what} than {n}"));
                }
                ok
            }
            Check::Required(names) => {
                let Value::Object(map) = instance else {
                    return true;
                };
                let mut ok = true;
                for name in names {
                    if !map.contains_key(name) {
                        ctx.fail(report, &|| format!("{name:?} is a required property"));
                        ok = false;
                    }
                }
                ok
            }
            Check::MultipleOf(m) => match (instance, m) {
                (Value::Number(n), Value::Number(m)) if !n.is_multiple_of(m) => {
                    ctx.fail(report, &|| format!("{n} is not a multiple of {m}"));
                    false
                }
                _ => true,
            },
            Check::Pattern(re) => {
                let Value::String(s) = instance else {
                    return true;
                };
                let ok = re.is_match(s);
                if !ok {
                    ctx.fail(report, &|| {
                        format!("{} does not match {:?}", short(instance), re.as_str())
                    });
                }
                ok
            }
            Check::Content { base64, json } => {
                let Value::String(s) = instance else {
                    return true;
                };
                let bytes = if *base64 {
                    match wafi_common::base64::decode(s) {
                        Ok(b) => b,
                        Err(_) => {
                            ctx.fail(report, &|| format!("{} is not base64", short(instance)));
                            return false;
                        }
                    }
                } else {
                    s.as_bytes().to_vec()
                };
                if *json && Value::parse_bytes(&bytes).is_err() {
                    ctx.fail(report, &|| {
                        format!("{} is not a JSON document", short(instance))
                    });
                    return false;
                }
                true
            }
            Check::Format(format) => {
                let Value::String(s) = instance else {
                    return true;
                };
                let ok = formats::valid(format, s);
                if !ok {
                    ctx.fail(report, &|| {
                        format!("{} is not a valid {format:?}", short(instance))
                    });
                }
                ok
            }
            Check::Unique => {
                let Value::Array(items) = instance else {
                    return true;
                };
                let ok = !items
                    .iter()
                    .enumerate()
                    .any(|(i, a)| items[i + 1..].iter().any(|b| equal(a, b)));
                if !ok {
                    ctx.fail(report, &|| "items are not unique".into());
                }
                ok
            }
            Check::DependentRequired(deps) => {
                let Value::Object(map) = instance else {
                    return true;
                };
                let mut ok = true;
                for (name, needs) in deps {
                    if map.contains_key(name) {
                        for need in needs.iter().filter(|n| !map.contains_key(n)) {
                            ctx.fail(report, &|| {
                                format!("{need:?} is required when {name:?} is present")
                            });
                            ok = false;
                        }
                    }
                }
                ok
            }
            Check::MaxProperties(n) | Check::MinProperties(n) => {
                let Value::Object(map) = instance else {
                    return true;
                };
                let len = map.len() as u64;
                let (ok, what) = if matches!(check, Check::MaxProperties(_)) {
                    (len <= *n, "more")
                } else {
                    (len >= *n, "fewer")
                };
                if !ok {
                    ctx.fail(report, &|| format!("{len} properties, {what} than {n}"));
                }
                ok
            }
            _ => unreachable!("not a leaf check"),
        }
    }

    fn resource_of(&self, node: NodeId) -> Option<usize> {
        match &self.nodes[node] {
            Node::Checks { resource, .. } => Some(*resource),
            Node::Bool(_) => None,
        }
    }
}

mod formats {
    use super::Format;

    pub(super) fn valid(format: &Format, s: &str) -> bool {
        match format {
            Format::DateTime => date_time(s),
            Format::Date => date(s),
            Format::Time => time(s),
            Format::Email => email(s),
            Format::Hostname { idna } => wafi_common::idna::hostname(s, *idna),
            Format::IdnHostname => wafi_common::idna::idn_hostname(s),
            Format::Ipv4 => ipv4(s),
            Format::Ipv6 => s.parse::<std::net::Ipv6Addr>().is_ok() && !s.contains('%'),
            Format::Uri => uri(s, true),
            Format::UriReference => uri(s, false),
            // IRIs are URIs with non-ASCII characters (RFC 3987).
            Format::Iri => iri(s, true),
            Format::IriReference => iri(s, false),
            // The local part may hold any Unicode (RFC 6531), the domain
            // is an internationalized host name.
            Format::IdnEmail => match s.rsplit_once('@') {
                Some((local, domain)) if !domain.starts_with('[') => {
                    email(&format!("{}@a", ascii(local))) && wafi_common::idna::idn_hostname(domain)
                }
                _ => email(&ascii(s)),
            },
            Format::UriTemplate => uri_template(s),
            Format::Uuid => uuid(s),
            Format::Regex => wafi_common::ecma_regex::is_valid(s),
            Format::JsonPointer => json_pointer(s),
            Format::RelativeJsonPointer => relative_json_pointer(s),
            Format::Duration => duration(s),
        }
    }

    fn digits(s: &str, n: usize) -> Option<u32> {
        (s.len() == n && s.bytes().all(|b| b.is_ascii_digit())).then(|| s.parse().ok())?
    }

    fn date(s: &str) -> bool {
        let b = s.as_bytes();
        if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
            return false;
        }
        let (Some(y), Some(m), Some(d)) = (
            digits(&s[0..4], 4),
            digits(&s[5..7], 2),
            digits(&s[8..10], 2),
        ) else {
            return false;
        };
        let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
        let days = match m {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if leap => 29,
            2 => 28,
            _ => return false,
        };
        (1..=days).contains(&d)
    }

    fn time(s: &str) -> bool {
        let b = s.as_bytes();
        if b.len() < 9 || b[2] != b':' || b[5] != b':' {
            return false;
        }
        let (Some(h), Some(m), Some(sec)) = (
            digits(&s[0..2], 2),
            digits(&s[3..5], 2),
            digits(&s[6..8], 2),
        ) else {
            return false;
        };
        let mut rest = &s[8..];
        if let Some(frac) = rest.strip_prefix('.') {
            let n = frac.bytes().take_while(u8::is_ascii_digit).count();
            if n == 0 {
                return false;
            }
            rest = &frac[n..];
        }
        let offset = match rest {
            "Z" | "z" => Some(0i32),
            _ if rest.len() == 6
                && (rest.starts_with('+') || rest.starts_with('-'))
                && &rest[3..4] == ":" =>
            {
                match (digits(&rest[1..3], 2), digits(&rest[4..6], 2)) {
                    (Some(oh), Some(om)) if oh <= 23 && om <= 59 => {
                        let total = (oh * 60 + om) as i32;
                        Some(if rest.starts_with('-') { -total } else { total })
                    }
                    _ => None,
                }
            }
            _ => None,
        };
        let Some(offset) = offset else { return false };
        if h > 23 || m > 59 || sec > 60 {
            return false;
        }
        // A leap second only at 23:59:60 UTC.
        sec < 60 || (h as i32 * 60 + m as i32 - offset).rem_euclid(1440) == 23 * 60 + 59
    }

    fn date_time(s: &str) -> bool {
        s.len() > 11 && matches!(s.as_bytes()[10], b'T' | b't') && date(&s[..10]) && time(&s[11..])
    }

    /// An address (RFC 5321 `Mailbox`): a dot-atom or quoted local part,
    /// at a host name or an address literal.
    fn email(s: &str) -> bool {
        let (local, domain) = if let Some(quoted) = s.strip_prefix('"') {
            // The quoted string's end: the first unescaped quote.
            let bytes = quoted.as_bytes();
            let mut i = 0;
            let mut end = None;
            while i < bytes.len() {
                match bytes[i] {
                    b'\\' if i + 1 < bytes.len() && (0x20..=0x7e).contains(&bytes[i + 1]) => i += 2,
                    b'\\' => return false,
                    b'"' => {
                        end = Some(i);
                        break;
                    }
                    0x20..=0x7e => i += 1,
                    _ => return false,
                }
            }
            let Some(end) = end else { return false };
            match quoted[end + 1..].strip_prefix('@') {
                Some(domain) => (None, domain),
                None => return false,
            }
        } else {
            let Some((local, domain)) = s.split_once('@') else {
                return false;
            };
            (Some(local), domain)
        };
        if let Some(local) = local {
            let atom = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b);
            if local.is_empty()
                || local.len() > 64
                || !local
                    .split('.')
                    .all(|part| !part.is_empty() && part.bytes().all(atom))
            {
                return false;
            }
        }
        match domain.strip_prefix('[').and_then(|d| d.strip_suffix(']')) {
            Some(literal) => match literal
                .get(..5)
                .filter(|tag| tag.eq_ignore_ascii_case("IPv6:"))
            {
                Some(_) => literal[5..].parse::<std::net::Ipv6Addr>().is_ok(),
                None => ipv4(literal),
            },
            None => wafi_common::idna::hostname(domain, true),
        }
    }

    fn ipv4(s: &str) -> bool {
        let parts: Vec<&str> = s.split('.').collect();
        parts.len() == 4
            && parts.iter().all(|p| {
                !p.is_empty()
                    && p.len() <= 3
                    && p.bytes().all(|b| b.is_ascii_digit())
                    && (p.len() == 1 || !p.starts_with('0'))
                    && p.parse::<u16>().is_ok_and(|n| n <= 255)
            })
    }

    /// A URI (`absolute`) or URI reference, by RFC 3986's grammar.
    fn uri(s: &str, absolute: bool) -> bool {
        let unreserved = |b: u8| b.is_ascii_alphanumeric() || b"-._~".contains(&b);
        let sub_delim = |b: u8| b"!$&'()*+,;=".contains(&b);
        // Every byte one of `ok`, or a %XX escape.
        let chars = |part: &str, ok: &dyn Fn(u8) -> bool| -> bool {
            let b = part.as_bytes();
            let mut i = 0;
            while i < b.len() {
                if b[i] == b'%' {
                    if !b.get(i + 1).is_some_and(u8::is_ascii_hexdigit)
                        || !b.get(i + 2).is_some_and(u8::is_ascii_hexdigit)
                    {
                        return false;
                    }
                    i += 3;
                } else if ok(b[i]) {
                    i += 1;
                } else {
                    return false;
                }
            }
            true
        };
        let pchar = |b: u8| unreserved(b) || sub_delim(b) || b == b':' || b == b'@';
        let (rest, fragment) = s.split_once('#').map_or((s, None), |(r, f)| (r, Some(f)));
        let (rest, query) = rest
            .split_once('?')
            .map_or((rest, None), |(r, q)| (r, Some(q)));
        for part in [fragment, query].into_iter().flatten() {
            if !chars(part, &|b| pchar(b) || b == b'/' || b == b'?') {
                return false;
            }
        }
        let scheme_end = rest.find(':').filter(|i| !rest[..*i].contains('/'));
        let rest = match scheme_end {
            Some(i) => {
                let scheme = &rest[..i];
                if !(scheme
                    .bytes()
                    .next()
                    .is_some_and(|b| b.is_ascii_alphabetic())
                    && scheme
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b)))
                {
                    return false;
                }
                &rest[i + 1..]
            }
            None if absolute => return false,
            None => rest,
        };
        let path = match rest.strip_prefix("//") {
            Some(after) => {
                let end = after.find('/').unwrap_or(after.len());
                let authority = &after[..end];
                let (userinfo, hostport) = match authority.rsplit_once('@') {
                    Some((u, h)) => (Some(u), h),
                    None => (None, authority),
                };
                if userinfo
                    .is_some_and(|u| !chars(u, &|b| unreserved(b) || sub_delim(b) || b == b':'))
                {
                    return false;
                }
                let (host, port) = if let Some(literal) = hostport.strip_prefix('[') {
                    let Some((inside, after)) = literal.split_once(']') else {
                        return false;
                    };
                    let ok = inside.parse::<std::net::Ipv6Addr>().is_ok()
                        || (inside.starts_with(['v', 'V']) && inside.contains('.'));
                    if !ok {
                        return false;
                    }
                    match after.strip_prefix(':') {
                        Some(port) => ("", Some(port)),
                        None if after.is_empty() => ("", None),
                        None => return false,
                    }
                } else {
                    match hostport.split_once(':') {
                        Some((h, p)) => (h, Some(p)),
                        None => (hostport, None),
                    }
                };
                if port.is_some_and(|p| !p.bytes().all(|b| b.is_ascii_digit()))
                    || !chars(host, &|b| unreserved(b) || sub_delim(b))
                {
                    return false;
                }
                &after[end..]
            }
            None => {
                // Without a scheme, the first segment may not hold a colon.
                if scheme_end.is_none()
                    && rest.split('/').next().is_some_and(|seg| seg.contains(':'))
                {
                    return false;
                }
                rest
            }
        };
        chars(path, &|b| pchar(b) || b == b'/')
    }

    /// `s` with its non-ASCII characters as letters, for internationalised
    /// addresses, whose grammar allows them where letters go.
    fn ascii(s: &str) -> String {
        s.chars()
            .map(|c| if c.is_ascii() { c } else { 'a' })
            .collect()
    }

    /// An IRI (RFC 3987): a URI with non-ASCII characters where escapes may
    /// be (as one, so never in a scheme), private-use ones in a query only.
    fn iri(s: &str, absolute: bool) -> bool {
        let private = |c: char| matches!(c, '\u{E000}'..='\u{F8FF}' | '\u{F0000}'..='\u{FFFFD}' | '\u{100000}'..='\u{10FFFD}');
        let (before, fragment) = s.split_once('#').map_or((s, ""), |(b, f)| (b, f));
        let outside_query = before.split_once('?').map_or(before, |(b, _)| b);
        if outside_query.chars().chain(fragment.chars()).any(private) {
            return false;
        }
        let escaped: String = s
            .chars()
            .map(|c| {
                if c.is_ascii() {
                    c.to_string()
                } else {
                    "%41".into()
                }
            })
            .collect();
        uri(&escaped, absolute)
    }

    /// Whether every `%` in `s` starts a %XX escape.
    fn escapes(s: &str) -> bool {
        let b = s.as_bytes();
        b.iter().enumerate().all(|(i, c)| {
            *c != b'%'
                || (b.get(i + 1).is_some_and(u8::is_ascii_hexdigit)
                    && b.get(i + 2).is_some_and(u8::is_ascii_hexdigit))
        })
    }

    /// An RFC 6570 template: literals, and `{...}` expressions of variables
    /// with an optional operator and modifiers.
    fn uri_template(s: &str) -> bool {
        let literal = |part: &str| {
            escapes(part)
                && part.chars().all(|c| {
                    !c.is_control()
                        && !matches!(
                            c,
                            ' ' | '"' | '<' | '>' | '\\' | '^' | '`' | '{' | '|' | '}'
                        )
                })
        };
        let mut rest = s;
        while let Some(open) = rest.find(['{', '}']) {
            if rest.as_bytes()[open] == b'}' || !literal(&rest[..open]) {
                return false;
            }
            let Some(close) = rest[open..].find('}') else {
                return false;
            };
            let expr = &rest[open + 1..open + close];
            let expr = expr
                .strip_prefix(['+', '#', '.', '/', ';', '?', '&', '=', ',', '!', '@', '|'])
                .unwrap_or(expr);
            let ok = !expr.is_empty()
                && expr.split(',').all(|spec| {
                    let name = match (spec.strip_suffix('*'), spec.rsplit_once(':')) {
                        (Some(name), _) => name,
                        (None, Some((name, length))) => {
                            // 1 to 9999, no leading zero.
                            if length.is_empty()
                                || length.len() > 4
                                || length.starts_with('0')
                                || !length.bytes().all(|b| b.is_ascii_digit())
                            {
                                return false;
                            }
                            name
                        }
                        (None, None) => spec,
                    };
                    !name.is_empty()
                        && escapes(name)
                        && name.split('.').all(|part| {
                            !part.is_empty()
                                && part
                                    .bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'%')
                        })
                });
            if !ok {
                return false;
            }
            rest = &rest[open + close + 1..];
        }
        literal(rest)
    }

    fn uuid(s: &str) -> bool {
        // Hex digits where a byte is 1, dashes where 2.
        const SHAPE: &[u8; 36] = b"111111112111121111211112111111111111";
        const HEX: [bool; 256] = {
            let mut hex = [false; 256];
            let mut b = 0;
            while b < 256 {
                hex[b] = (b as u8).is_ascii_hexdigit();
                b += 1;
            }
            hex
        };
        s.len() == 36
            && s.bytes().zip(SHAPE).all(|(b, shape)| {
                if *shape == b'2' {
                    b == b'-'
                } else {
                    HEX[usize::from(b)]
                }
            })
    }

    fn json_pointer(s: &str) -> bool {
        (s.is_empty() || s.starts_with('/')) && {
            let mut chars = s.chars();
            let mut ok = true;
            while let Some(c) = chars.next() {
                if c == '~' && !matches!(chars.next(), Some('0' | '1')) {
                    ok = false;
                }
            }
            ok
        }
    }

    fn relative_json_pointer(s: &str) -> bool {
        let n = s.bytes().take_while(u8::is_ascii_digit).count();
        if n == 0 || (n > 1 && s.starts_with('0')) {
            return false;
        }
        let rest = &s[n..];
        rest == "#" || json_pointer(rest)
    }

    fn duration(s: &str) -> bool {
        let Some(rest) = s.strip_prefix('P') else {
            return false;
        };
        if rest.is_empty() {
            return false;
        }
        if let Some(weeks) = rest.strip_suffix('W') {
            return !weeks.is_empty() && weeks.bytes().all(|b| b.is_ascii_digit());
        }
        let (date, time) = match rest.split_once('T') {
            Some((d, t)) => (d, Some(t)),
            None => (rest, None),
        };
        let units = |part: &str, order: &[u8]| -> Option<usize> {
            let mut at = 0;
            let mut count = 0;
            let mut digits = 0;
            for b in part.bytes() {
                if b.is_ascii_digit() {
                    digits += 1;
                    continue;
                }
                let pos = order[at..].iter().position(|u| *u == b)?;
                if digits == 0 {
                    return None;
                }
                at += pos + 1;
                count += 1;
                digits = 0;
            }
            (digits == 0).then_some(count)
        };
        let Some(d) = units(date, b"YMD") else {
            return false;
        };
        match time {
            Some(t) => units(t, b"HMS").is_some_and(|n| n > 0),
            None => d > 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Our value of a `serde_json::json!` literal.
    macro_rules! json {
        ($($t:tt)+) => {
            Value::from(&serde_json::json!($($t)+))
        };
    }

    #[test]
    fn validates_and_reports() {
        let v = Validator::from_value(&json!({
            "type": "object",
            "required": ["id", "items"],
            "properties": {
                "id": {"type": "integer", "minimum": 1},
                "items": {"type": "array", "items": {"$ref": "#/$defs/item"}, "maxItems": 2},
            },
            "additionalProperties": false,
            "$defs": {"item": {"type": "string", "pattern": "^[a-z]+$"}}
        }))
        .unwrap();
        assert!(v.is_valid(&json!({"id": 3, "items": ["a"]})));
        let errors = v.errors(&json!({"id": 0, "items": ["A", 1, "b"], "x": 1}), 5);
        let mut paths: Vec<&str> = errors.iter().map(|e| e.path.as_str()).collect();
        paths.sort();
        assert_eq!(
            paths,
            ["", "/id", "/items", "/items/0", "/items/1"],
            "{errors:?}"
        );
        assert_eq!(
            v.errors(&json!({"id": 0, "items": ["A", 1, "b"], "x": 1}), 2)
                .len(),
            2
        );
        assert!(
            v.errors(&json!({"id": 1}), 5)[0]
                .message
                .contains("\"items\" is a required property")
        );
    }

    #[test]
    fn refuses_bad_schemas() {
        assert!(Validator::from_value(&json!({"type": "nonsense"})).is_err());
        assert!(Validator::from_value(&json!({"minLength": -1})).is_err());
        assert!(Validator::from_value(&json!({"$ref": "#/nowhere"})).is_err());
        assert!(Validator::from_value(&json!({"$ref": "other.json"})).is_err());
        assert!(Validator::from_value(&json!({"pattern": "(?=x)"})).is_err());
        assert!(Validator::from_value(&json!({"anyOf": []})).is_err());
    }

    #[test]
    fn reads_documents_where_their_schemas_are() {
        let doc = serde_json::json!({
            "paths": {
                "/a": {"post": {"schema": {"$ref": "#/components/schemas/item"}}},
                "/b": {"post": {"schema": {
                    "type": "object",
                    "properties": {
                        "items": {"type": "array", "items": {"$ref": "#/components/schemas/item"}},
                        "first": {"$ref": "#/paths/~1a/post/schema"}
                    },
                    "additionalProperties": false,
                    "required": ["items"]
                }}},
                "/c": {"post": {"schema": {"$ref": "#/components/schemas/missing"}}}
            },
            "components": {"schemas": {"item": {
                "type": "object",
                "properties": {"n": {"type": "integer", "minimum": 1}},
                "required": ["n"]
            }}}
        });
        let mut d = Document::new(&doc).unwrap();
        assert!(d.add("/paths/~1c/post/schema").is_err());
        assert!(d.add("/paths/~1d").is_err());
        let mut d = Document::new(&doc).unwrap();
        let a = d.add("/paths/~1a/post/schema").unwrap();
        let b = d.add("/paths/~1b/post/schema").unwrap();
        let validator = d.finish();
        let (a, b) = (validator(a), validator(b));
        assert!(a.is_valid(&json!({"n": 2})) && !a.is_valid(&json!({"n": 0})));
        assert!(b.is_valid(&json!({"items": [{"n": 1}], "first": {"n": 5}})));
        // Reported in the schema's order, as unreported they are not.
        let errors = b.errors(&json!({"items": [{"n": 0}, {}], "x": 1}), 5);
        let messages: Vec<String> = errors
            .iter()
            .map(|e| format!("{}: {}", e.path, e.message))
            .collect();
        assert_eq!(
            messages,
            [
                ": additional property \"x\" is not allowed",
                "/items/0/n: 0 is not at least 1",
                "/items/1: \"n\" is a required property",
            ]
        );
        assert!(!b.is_valid(&json!({"first": {"n": 5}})));
    }

    #[test]
    fn kinds_decide_without_a_look() {
        // Types alone, through references; integers by value from draft 6,
        // as written in draft 4.
        let v = Validator::from_value(&json!({
            "items": {"oneOf": [{"$ref": "#/$defs/int"}, {"type": "string"}, {"enum": [1.5, null]}]},
            "$defs": {"int": {"type": "integer"}}
        }))
        .unwrap();
        assert!(v.is_valid(&Value::parse(r#"[1, 2.0, "x", 1.50, null]"#).unwrap()));
        assert!(!v.is_valid(&Value::parse("[2.5]").unwrap()));
        assert!(!v.is_valid(&Value::parse("[true]").unwrap()));
        let d4 = Validator::from_value(&json!({
            "$schema": "http://json-schema.org/draft-04/schema#",
            "items": {"type": "integer"}
        }))
        .unwrap();
        assert!(d4.is_valid(&Value::parse("[1, -0]").unwrap()));
        assert!(!d4.is_valid(&Value::parse("[1.0]").unwrap()));
        assert_eq!(d4.errors(&Value::parse("[1.0]").unwrap(), 5)[0].path, "/0");
    }

    #[test]
    fn resolves_uris() {
        let r = |b: &str, x: &str| resolve(b, x).unwrap();
        assert_eq!(r("http://a/b/c/d;p?q", "g"), "http://a/b/c/g");
        assert_eq!(r("http://a/b/c/d;p?q", "../g"), "http://a/b/g");
        assert_eq!(r("http://a/b/c/d;p?q", "/g"), "http://a/g");
        assert_eq!(r("http://a/b/c/d;p?q", "#s"), "http://a/b/c/d;p?q#s");
        assert_eq!(r("http://a/b/c/d;p?q", "../../../g"), "http://a/g");
        assert_eq!(
            r("json-schema:///", "item.json"),
            "json-schema:///item.json"
        );
        assert_eq!(
            r("file:///etc/wafi/a.json", "defs/b.json#/x"),
            "file:///etc/wafi/defs/b.json#/x"
        );
        assert_eq!(
            r("urn:uuid:deadbeef-1234-ffff-ffff-4321feebdaed", "#foo"),
            "urn:uuid:deadbeef-1234-ffff-ffff-4321feebdaed#foo"
        );
    }

    /// The JSON Schema Test Suite, where at hand (WAFI_TEST_JSON_SCHEMA
    /// names its `validation` directory): every test case, required and
    /// optional, of drafts 4 to 2020-12, except those that need the drafts'
    /// meta-schemas (not embedded here) or regex lookaround; `format`
    /// assertions in the drafts that assert them.
    #[test]
    fn json_schema_test_suite() {
        let Ok(dir) = std::env::var("WAFI_TEST_JSON_SCHEMA") else {
            return;
        };
        let compatible = |rule: Option<&str>, version: u32| -> bool {
            let Some(rule) = rule else { return true };
            let mut valid = true;
            for constraint in rule.split(',') {
                let (op, number) = if let Some(n) = constraint.strip_prefix("<=") {
                    ("<=", n)
                } else if let Some(n) = constraint.strip_prefix('=') {
                    ("=", n)
                } else {
                    ("", constraint)
                };
                let n: u32 = number.parse().unwrap();
                valid = match op {
                    "<=" => version <= n,
                    "=" => version == n,
                    _ => version >= n,
                };
                if version <= n {
                    break;
                }
            }
            valid
        };
        let implemented = |file: &str| {
            [
                "format-date-time",
                "format-date.",
                "format-time",
                "format-email",
                "format-hostname",
                "format-ipv4",
                "format-ipv6",
                "format-uri.",
                "format-uri-reference",
                "format-uuid",
                "format-regex",
                "format-json-pointer",
                "format-relative-json-pointer",
                "format-duration",
                "format-unknown",
                "format-iri",
                "format-idn-email",
                "format-idn-hostname",
                "format-uri-template",
            ]
            .iter()
            .any(|f| file.starts_with(f))
        };
        let mut failures = Vec::new();
        let (mut passed, mut skipped) = (0, 0);
        for (version, draft) in [
            (4, "http://json-schema.org/draft-04/schema#"),
            (6, "http://json-schema.org/draft-06/schema#"),
            (7, "http://json-schema.org/draft-07/schema#"),
            (2019, "https://json-schema.org/draft/2019-09/schema"),
            (2020, "https://json-schema.org/draft/2020-12/schema"),
        ] {
            let with_dialect = |schema: &Value| -> Value {
                let mut schema = schema.clone();
                if let Some(object) = schema.as_object_mut() {
                    if !object.contains_key("$schema") {
                        object.insert("$schema".to_string(), Value::String(draft.to_string()));
                    }
                }
                schema
            };
            // The required tests and the optional ones.
            let mut files: Vec<_> = ["tests", "tests/optional"]
                .iter()
                .flat_map(|sub| std::fs::read_dir(format!("{dir}/{sub}")).unwrap())
                .map(|f| f.unwrap().path())
                .collect();
            files.sort();
            for path in files {
                if path.extension().is_none_or(|e| e != "json") {
                    continue;
                }
                let file = path.file_name().unwrap().to_string_lossy().into_owned();
                let doc: Value = Value::parse(&std::fs::read_to_string(&path).unwrap()).unwrap();
                for case in doc["tests"].as_array().unwrap() {
                    let count = case["tests"].as_array().unwrap().len();
                    if !compatible(case["compatibility"].as_str(), version) {
                        continue;
                    }
                    let tags: Vec<&str> = case["tags"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .collect();
                    let asserting = version <= 7;
                    if (tags.contains(&"format-assertion") && !(asserting && implemented(&file)))
                        || (tags.contains(&"format-annotation") && asserting)
                    {
                        skipped += count;
                        continue;
                    }
                    // Booleans are no draft 4 schemas.
                    if version == 4 && case["schema"].is_boolean() {
                        skipped += count;
                        continue;
                    }
                    let external: HashMap<String, Value> = case["externalSchemas"]
                        .as_object()
                        .into_iter()
                        .flatten()
                        .map(|(uri, schema)| (uri.clone(), with_dialect(schema)))
                        .collect();
                    let loader = move |uri: &str| -> anyhow::Result<Value> {
                        external
                            .get(uri)
                            .cloned()
                            .with_context(|| format!("no external schema {uri}"))
                    };
                    let name = format!("draft{version} {file} {}", case["description"]);
                    let validator = match Validator::with_loader(
                        &with_dialect(&case["schema"]),
                        DEFAULT_BASE,
                        &loader,
                    ) {
                        Ok(v) => v,
                        Err(e) => {
                            let text = format!("{e:#}");
                            if text.contains("json-schema.org") || text.contains("is not supported")
                            {
                                skipped += count;
                            } else {
                                failures.push(format!("{name}: compile: {text}"));
                            }
                            continue;
                        }
                    };
                    for test in case["tests"].as_array().unwrap() {
                        let want = test["valid"].as_bool().unwrap();
                        if validator.is_valid(&test["data"]) == want
                            && validator.errors(&test["data"], 5).is_empty() == want
                        {
                            passed += 1;
                        } else {
                            failures.push(format!("{name} / {}: want {want}", test["description"]));
                        }
                    }
                }
            }
        }
        eprintln!(
            "JSON Schema Test Suite: {passed} passed, {skipped} skipped, {} failed",
            failures.len()
        );
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }
}
