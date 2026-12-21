// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Audit journal body framing (u32 BE length-prefixed text/bytes, u64 BE integers, 0/1 option tags),
//! page stamp (`audit.stamp.v1`), and break notice (`audit.break.v1`) codecs.

pub(super) const LINK_TAG: &str = "audit.link_line.v1";
pub(super) const STAMP_TAG: &str = "audit.stamp.v1";
pub(super) const CERT_TAG: &str = "audit.notary_delegation.v1";
pub(super) const BREAK_TAG: &str = "audit.break.v1";
pub(super) const MINTED_MARK: &str = "minted_via";
pub(super) const DELEGATE_MARK: &str = "delegate";

pub(super) type Writer = crate::journal::Framed<false>;
pub(super) type Reader<'a> = crate::journal::Fields<'a, false>;

// Signature preimage: domain, NUL, then u64 BE length-prefixed fields.
pub(super) struct Preimage(pub(super) Vec<u8>);

impl Preimage {
    pub(super) fn new(domain: &str) -> Self {
        Self([domain.as_bytes(), &[0]].concat())
    }

    pub(super) fn bytes(&mut self, bytes: &[u8]) -> &mut Self {
        self.0
            .extend_from_slice(&u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_be_bytes());
        self.0.extend_from_slice(bytes);
        self
    }

    pub(super) fn num(&mut self, n: u64) -> &mut Self {
        self.bytes(&n.to_be_bytes())
    }
}

pub(super) use busbar_plugin_sdk::codec::hex_lower as hex;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct StampBody {
    pub(super) node: u64,
    pub(super) from: u64,
    pub(super) to: u64,
    pub(super) fingerprint: [u8; 32],
    pub(super) kind: String,
    pub(super) sealer: u64,
    pub(super) host: String,
    pub(super) every: u64,
    pub(super) stamped_ms: u64,
    pub(super) down_from_ms: u64,
    pub(super) down_to_ms: u64,
    pub(super) crypto: String,
    pub(super) sig_alg: String,
    pub(super) key_id: String,
    pub(super) key_cert: u64,
    pub(super) signature: Vec<u8>,
}

impl StampBody {
    pub(super) fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.text(STAMP_TAG);
        for n in [self.node, self.from, self.to] {
            w.num(n);
        }
        w.bytes(&self.fingerprint);
        w.text(&self.kind);
        w.num(self.sealer);
        w.text(&self.host);
        for n in [
            self.every,
            self.stamped_ms,
            self.down_from_ms,
            self.down_to_ms,
        ] {
            w.num(n);
        }
        for text in [&self.crypto, &self.sig_alg, &self.key_id] {
            w.text(text);
        }
        w.num(self.key_cert);
        w.bytes(&self.signature);
        w.finish()
    }

    pub(super) fn decode(body: &[u8]) -> Option<Self> {
        let mut r = Reader::new(body);
        if r.text()? != STAMP_TAG {
            return None;
        }
        let stamp = Self {
            node: r.num()?,
            from: r.num()?,
            to: r.num()?,
            fingerprint: r.bytes32()?,
            kind: r.text()?.to_owned(),
            sealer: r.num()?,
            host: r.text()?.to_owned(),
            every: r.num()?,
            stamped_ms: r.num()?,
            down_from_ms: r.num()?,
            down_to_ms: r.num()?,
            crypto: r.text()?.to_owned(),
            sig_alg: r.text()?.to_owned(),
            key_id: r.text()?.to_owned(),
            key_cert: r.num()?,
            signature: r.bytes()?.to_vec(),
        };
        r.done().then_some(stamp)
    }

    pub(super) fn preimage(&self) -> Vec<u8> {
        let mut p = Preimage::new("busbar.audit.stamp.v1");
        p.num(self.node)
            .num(self.from)
            .num(self.to)
            .bytes(&self.fingerprint);
        p.bytes(self.kind.as_bytes())
            .num(self.sealer)
            .bytes(self.host.as_bytes());
        p.num(self.every)
            .num(self.stamped_ms)
            .num(self.down_from_ms)
            .num(self.down_to_ms);
        p.bytes(self.crypto.as_bytes())
            .bytes(self.sig_alg.as_bytes())
            .bytes(self.key_id.as_bytes());
        p.num(self.key_cert);
        p.0
    }

    pub(super) fn json(&self, at: u64) -> String {
        format!(
            r#"{{"node_seq":{at},"node":{},"from":{},"to":{},"fingerprint":"{}","kind":{},"sealer":{},"host":{},"every":{},"stamped_ms":{},"down_from_ms":{},"down_to_ms":{},"crypto":{},"sig_alg":{},"key_id":{},"key_cert":{},"signature":"{}"}}"#,
            self.node,
            self.from,
            self.to,
            hex(&self.fingerprint),
            super::quote(&self.kind),
            self.sealer,
            super::quote(&self.host),
            self.every,
            self.stamped_ms,
            self.down_from_ms,
            self.down_to_ms,
            super::quote(&self.crypto),
            super::quote(&self.sig_alg),
            super::quote(&self.key_id),
            self.key_cert,
            hex(&self.signature),
        )
    }
}

// Signed by the deployment (Bootstrap) key where a node's chain stops being vouched for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct BreakBody {
    pub(super) node: u64,
    pub(super) sealer: u64,
    pub(super) last_good: u64,
    pub(super) unsealed_from: u64,
    pub(super) unsealed_to: u64,
    pub(super) journal_from: u64,
    pub(super) journal_to: u64,
    pub(super) reason: &'static str,
    pub(super) detected_ms: u64,
    pub(super) host: String,
    pub(super) crypto: String,
    pub(super) sig_alg: String,
    pub(super) key_id: String,
    pub(super) signature: Vec<u8>,
}

impl BreakBody {
    fn numbers(&self) -> [u64; 7] {
        [
            self.node,
            self.sealer,
            self.last_good,
            self.unsealed_from,
            self.unsealed_to,
            self.journal_from,
            self.journal_to,
        ]
    }

    pub(super) fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.text(BREAK_TAG);
        for n in self.numbers() {
            w.num(n);
        }
        w.text(self.reason);
        w.num(self.detected_ms);
        for text in [&self.host, &self.crypto, &self.sig_alg, &self.key_id] {
            w.text(text);
        }
        w.bytes(&self.signature);
        w.finish()
    }

    pub(super) fn preimage(&self) -> Vec<u8> {
        let mut p = Preimage::new("busbar.audit.break.v1");
        for n in self.numbers() {
            p.num(n);
        }
        p.bytes(self.reason.as_bytes())
            .num(self.detected_ms)
            .bytes(self.host.as_bytes());
        p.bytes(self.crypto.as_bytes())
            .bytes(self.sig_alg.as_bytes())
            .bytes(self.key_id.as_bytes());
        p.0
    }
}
