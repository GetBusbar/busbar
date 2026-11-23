// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `OpVerb` axis — busbar's semantic operation vocabulary, in TWO parts.
//!
//! ```text
//! OpVerb::Verb { op: OpShape, name: &'static str }
//!                   ^^^^^^^^^^^   ^^^^^^^^^^^^^^^^^^
//!                   THE SHAPE      THE WORD ON THE WIRE
//!                   core's         data a protocol supplies
//!                   closed tag     about itself
//! ```
//!
//! Read this file as a pair with `transport.rs`, exactly as that file's header says: both are
//! coarse, closed tags whose whole value is that adding a variant is a compile error at every site
//! that must now decide something. What changed here in 1.6.0 is WHICH tag carries that property.
//!
//! ## WHY THE SPLIT, AND WHAT WENT WRONG WITHOUT IT
//!
//! `OpVerb` (then spelled `Operation`) was thirteen flat variants: seven named for one
//! protocol family's endpoints and six named for shapes (`Invoke` … `Control`). The six were
//! already the product of this same collapse — one variant per plane METHOD would have been ~20
//! arms at every exhaustive match — but the seven were never put through it, because when they
//! were written there was only one protocol family and its endpoint names and its shapes were
//! indistinguishable.
//!
//! They are distinguishable now, and the difference is the whole of the plugin seam. `OpVerb` is
//! the vocabulary the plugin ABI carries across a `dlopen` boundary. A verb named for one family's
//! endpoint, sitting in a core enum, means a plugin author adding a protocol must edit a CORE type
//! to name their own methods — which is precisely the coupling the seam exists to remove, and it
//! fails the deletion test on line one: "deleting a plane should be 4 files or so, and the app
//! never knew it existed" is not true of a core enum that had to list one plane's verbs. Those
//! seven constants are gone from this file; a plane declares its own words with
//! [`OpVerb::declared`].
//!
//! So the core keeps the part that is genuinely core — the SHAPE of the exchange — and the wire
//! word rides as DATA.
//!
//! ## THE SHAPES ARE DERIVED FROM REQUEST/RESPONSE SHAPE, NOT FROM METHOD COUNT
//!
//! | shape | the exchange |
//! |---|---|
//! | [`OpShape::Invoke`] | named target + args → content/artifacts or error |
//! | [`OpShape::Catalogue`] | query (+cursor) → list of named things with schemas |
//! | [`OpShape::Fetch`] | named thing → its content; nothing runs |
//! | [`OpShape::Task`] | id → state/artifacts, or a lifecycle command |
//! | [`OpShape::Subscribe`] | target + intent → an acknowledgement |
//! | [`OpShape::Control`] | handshake, liveness, knobs; no subject |
//!
//! Which of a plane's methods lands on which row is the plane's declaration, not this file's.
//!
//! **MANY ENDPOINTS OF ONE FAMILY MAY BE ONE SHAPE, and that is a finding rather than a
//! convenience.** Endpoints that differ only in what they compute are the SAME exchange: name a
//! target, hand it arguments, get content or an error back. Everything that differs between them —
//! does it stream, does it report usage, is the body multipart, is the response bytes rather than
//! JSON — is ALREADY an `OperationHandler` fact and has been since this module's first header said
//! so ("it carries NO capability booleans"). What was left on the tag after those facts moved to
//! the vtable was the endpoint's NAME, which is what now rides in `name`.
//!
//! **INCREMENTAL DELIVERY IS NOT AN OPERATION**, for the same reason and unchanged: `wants_stream()` is an
//! `OperationHandler` fact, which is why a send and its incrementally answered twin are one shape.
//!
//! **Both directions ride the same shapes.** busbar-as-client listing an upstream's catalogue is a
//! `Catalogue` egress; busbar-as-server answering it is a `Catalogue` ingress.
//!
//! ## WHAT IS LOAD-BEARING TODAY, STATED RATHER THAN CLAIMED
//!
//! Two of the six carry traffic: [`OpShape::Invoke`] and [`OpShape::Subscribe`]. Those two are the
//! ones with an IR subclass and a constructor. The other four are declared AHEAD of the cells that
//! will construct them, which is the same deliberate posture the previous header took and for the
//! same reason: their arrival is what makes every exhaustive match a compile error until it has an
//! answer.
//!
//! ## `name` IS A METRIC LABEL, SO ITS VALUES ARE CLOSED
//!
//! [`OpVerb::name`] is the tracing/metrics `op` field and the `paths:` config key. An unbounded
//! caller-supplied string reaching it is a cardinality explosion. Nothing constructs an `OpVerb`
//! from the wire: the entire set of values that exist is [`OpVerb::ALL`] (the six shape verbs the
//! core owns) plus `proto::registry::declared_verbs()` (the verbs the registered protocols declare,
//! folded at boot from plane operation declarations). Every one of them is an associated or
//! module-level `const` — here for the shapes, in the declaring plane's own module for its words,
//! built with [`OpVerb::declared`] — and a protocol's `resolve_operation` RETURNS one of these
//! constants after matching the wire word; it never builds one out of the wire word. `Verb`'s
//! fields are `pub(crate)` to this module's readers by pattern only; the constants are the
//! constructors.

/// THE SHAPE OF AN EXCHANGE — the closed tag the agnostic core is allowed to know about, and the
/// half of [`OpVerb`] that survives a `dlopen` boundary as a discriminant rather than as a word.
///
/// Closed set — adding one is a compile error at every exhaustive match (the removability/symmetry
/// gate, now pointed at the thing that is genuinely core). There is no catch-all arm anywhere in the
/// tree on this type, deliberately: a `_ =>` here would mean a shape arrived and nothing had to
/// decide anything about it, which is the failure this tag exists to prevent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OpShape {
    /// A caller names a target and hands it arguments, and gets content or an error back. The only
    /// shape with a BILLING SUBJECT and the only one that can be answered incrementally: something
    /// ran, it took a measurable amount of work, and the answer can arrive in pieces.
    Invoke,
    /// A query answered with a list of named things and their schemas. The discovery half of every
    /// protocol on this axis; one shape because a callable list, a resource list and a self-description document
    /// differ in their CONTENT, not in their shape.
    Catalogue,
    /// A named thing resolved to its content. Distinct from [`OpShape::Invoke`] because nothing
    /// runs: there are no arguments and no execution, so nothing to bill per call and nothing that
    /// can fail the way a callable target can fail.
    Fetch,
    /// A task id resolved to its state and artifacts, or a lifecycle command applied to one.
    ///
    /// **THIS IS THE ROW THAT PAYS FOR THE WHOLE THESIS, AND IT MUST NOT BE SPLIT.** A callable-target plane's
    /// tasks and a delegation plane's tasks are the SAME SHAPE, so they land on the SAME shape. Two of
    /// these would make "one core, many protocols" an assertion again — a per-plane pair of task
    /// variants is an `if protocol ==` spelled as an enum, and every exhaustive match in the tree
    /// would decide the same thing twice.
    ///
    /// **ONE SHAPE IS NOT YET ONE STORE, and the gap is stated rather than glossed.** The two
    /// planes are backed by two substrates today: `crate::plane::taskstore` writes every state
    /// change through to the configured governance store and rehydrates at boot, while the callable-target
    /// plane's own task table is an IN-PROCESS registry that disclaims durability in its own
    /// header. That is a property of the SUBSTRATE, not of this axis.
    Task,
    /// Registration and deregistration of a callback or a stream. The subject is the SUBSCRIPTION,
    /// not the events: delivering them is the transport's business, and a shape that tried to
    /// describe the delivery would be describing a channel rather than a request.
    Subscribe,
    /// Handshake, liveness and knobs — the exchanges that are ABOUT the connection rather than about
    /// a payload. Small in, small out, no invoked target, no billing subject.
    Control,
}

impl OpShape {
    /// Every shape, so a site that must cover all of them cannot silently cover some. The same role
    pub const ALL: &'static [OpShape] = &[
        OpShape::Invoke,
        OpShape::Catalogue,
        OpShape::Fetch,
        OpShape::Task,
        OpShape::Subscribe,
        OpShape::Control,
    ];

    /// MAY AN EXCHANGE OF THIS SHAPE BE ANSWERED INCREMENTALLY? The core's floor under
    pub const fn may_stream(self) -> bool {
        match self {
            OpShape::Invoke => true,

            OpShape::Catalogue
            | OpShape::Fetch
            | OpShape::Task
            | OpShape::Subscribe
            | OpShape::Control => false,
        }
    }

    /// The shape's own stable word, used as the `name` of the verb a protocol-surface shape carries
    pub const fn as_str(self) -> &'static str {
        match self {
            OpShape::Invoke => "invoke",
            OpShape::Catalogue => "catalogue",
            OpShape::Fetch => "fetch",
            OpShape::Task => "task",
            OpShape::Subscribe => "subscribe",
            OpShape::Control => "control",
        }
    }
}

/// ONE SEMANTIC OPERATION — a [`OpShape`] plus the word the wire calls it.
///
/// Spelled `OpVerb` (it was `Operation` while it lived in `busbar-api`) because the transport
/// surface's per-binding record is `transport::Operation`, and one crate names one thing once.
///
/// The `Verb` variant is the only variant and that is the point: the core's verdicts are taken on
/// `op`, which is closed, and the word is carried through untouched. A protocol that adds a method
/// adds a `const` in ITS OWN module; it does not touch this enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OpVerb {
    Verb {
        /// The shape the pipeline decides on.
        op: OpShape,
        /// The operator-visible word. BOUNDED: see the module header — every value is one of the
        /// shape constants below or a plane's declared `const`, and none is built from a request.
        name: &'static str,
    },
}

impl OpVerb {
    pub const INVOKE: OpVerb = OpVerb::of(OpShape::Invoke);
    pub const CATALOGUE: OpVerb = OpVerb::of(OpShape::Catalogue);
    pub const FETCH: OpVerb = OpVerb::of(OpShape::Fetch);
    pub const TASK: OpVerb = OpVerb::of(OpShape::Task);
    pub const SUBSCRIBE: OpVerb = OpVerb::of(OpShape::Subscribe);
    pub const CONTROL: OpVerb = OpVerb::of(OpShape::Control);

    /// EVERY OPERATION THE CORE ITSELF OWNS — the six protocol-surface verbs, one per shape. This
    pub const ALL: &'static [OpVerb] = &[
        OpVerb::INVOKE,
        OpVerb::CATALOGUE,
        OpVerb::FETCH,
        OpVerb::TASK,
        OpVerb::SUBSCRIBE,
        OpVerb::CONTROL,
    ];

    /// A PLANE-DECLARED verb: one of the core's shapes plus the plane's own wire word. `const` and
    /// `'static` so it is meant to seed a `const` in the declaring plane's module, never a word read off
    /// a request: the set of names stays the closed set the module header describes.
    pub const fn declared(op: OpShape, name: &'static str) -> OpVerb {
        OpVerb::Verb { op, name }
    }

    /// The verb a shape carries when the shape's own word is the name. Private: the six shape constants
    /// above are its only callers.
    const fn of(op: OpShape) -> OpVerb {
        OpVerb::Verb {
            op,
            name: op.as_str(),
        }
    }

    /// The shape the core decides on.
    pub const fn shape(self) -> OpShape {
        match self {
            OpVerb::Verb { op, .. } => op,
        }
    }

    /// Stable identifier — the metrics label and the `paths:` config key.
    pub const fn name(self) -> &'static str {
        match self {
            OpVerb::Verb { name, .. } => name,
        }
    }
}
