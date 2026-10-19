// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Secret plugin kind (`Secret` trait, `secret` module, wire records, and host proxy).

crate::kind! {
    /// Resolves a secret reference to bytes; core owns caching, TTL, zeroizing, and audit.
    pub trait Secret: kind = 2, abi = 2 {
        views {}
        pods {
            /// `D_SUGAR` header followed by four nested `TEXT` records (word, settings key, shown placeholder, refusal noun).
            pub struct SugarRec { pub role: u32, pub flags: u32 }
        }
        tags {
            /// Secret bytes (required once in an OK answer).
            VALUE = 0x0100;
            /// Reference shorthand (`SugarRec` + 4 `TEXT` records, max 4 per plugin).
            D_SUGAR = 0x0180;
            /// Required JSON Schema for a reference's `settings` object (validated at `--validate`/boot).
            D_REF_SCHEMA = 0x0181;
            /// Empty marker allowing offline `--validate` resolution (compiled-in signed images only; rejected on drop-ins).
            D_RESOLVES_OFFLINE = 0x0182;
        }
        consts {
            REQUIRED: u64 = 0b1;
            /// Backend lease duration in seconds (advisory; core decides cache TTL).
            F_LEASE_S: u32 = 0x100;
            SUGAR_ROLE_NONE: u32 = 0;
            SUGAR_ROLE_FILL: u32 = 1;
            SUGAR_ROLE_PATH: u32 = 2;
            SUGAR_ALIAS: u32 = 1;
            M_RESOLVE: u64 = 1 << 0;
        }
        /// Resolve a reference's `settings` JSON (`VALUE`, optional `FACT(F_LEASE_S)`).
        async fn resolve(&self, h: &'static Host, reference: ChainBytes) -> Result<Reply, Fail>;

        extras {
            /// Emit `D_RESOLVES_OFFLINE` (compiled-in images only).
            pub fn resolves_offline(d: &mut crate::plugin::Describe<'_>) {
                d.item(tag::D_RESOLVES_OFFLINE, &[]);
            }

            /// Emit a `D_SUGAR` shorthand item (`SugarRec` + word, key, shown, names).
            pub fn sugar(
                d: &mut crate::plugin::Describe<'_>,
                role: u32,
                flags: u32,
                word: &str,
                key: &str,
                shown: &str,
                names: &str,
            ) {
                if let Some(body) = sugar_body(role, flags, [word, key, shown, names]) {
                    d.item(tag::D_SUGAR, &body);
                }
            }

            fn sugar_body(role: u32, flags: u32, texts: [&str; 4]) -> Option<Vec<u8>> {
                use crate::records::{Reply, Writer};
                use zerocopy::IntoBytes;

                let mut tail = Reply::new();
                for text in texts {
                    tail.put_text(crate::records::tag::TEXT, text).ok()?;
                }
                let mut body = Vec::with_capacity(size_of::<SugarRec>() + tail.len());
                body.extend_from_slice(SugarRec { role, flags }.as_bytes());
                body.extend_from_slice(tail.as_bytes());
                Some(body)
            }

            /// Host-side typed proxy for a secret plugin instance.
            #[cfg(feature = "host")]
            pub struct Proxy {
                // Drop order invariant: drop `live` first so `inst` drops the final `Arc` under the close entry guard.
                live: std::sync::Arc<crate::ffi::host::Instance<Marker>>,
                inst: std::sync::Arc<crate::host_side::driver::Instance>,
            }

            #[cfg(feature = "host")]
            impl Proxy {
                /// Bind to a secret instance; returns `None` if `inst` is another kind.
                pub fn bind(inst: std::sync::Arc<crate::host_side::driver::Instance>) -> Option<Self> {
                    let live = inst.live::<Marker>()?;
                    Some(Proxy { inst, live })
                }

                pub fn instance(&self) -> &std::sync::Arc<crate::host_side::driver::Instance> {
                    &self.inst
                }

                pub fn resolve<'a, N: crate::host_side::needs::Needs>(
                    &'a self,
                    drv: &'a mut crate::host_side::driver::Driver<'a, N>,
                    req: crate::host_side::out_bufs::HostOut,
                ) -> impl core::future::Future<
                    Output = Result<crate::host_side::answer::OwnedAnswer, crate::fail::CallError>,
                > + Send
                + 'a {
                    use crate::host_side::proxy;
                    proxy::chain::<Marker, _, _>(
                        &self.inst,
                        drv,
                        proxy::entry(M_RESOLVE),
                        req,
                        |req, lease| {
                            let (bufs, at) = proxy::staged(req);
                            self.live
                                .start(slot::resolve, bufs, |b, cross| pack::resolve(crate::host_side::proxy::now(), b.get(at), cross), lease)
                                .into()
                        },
                    )
                }
            }

            #[cfg(test)]
            mod tests {
                use super::*;
                use crate::records::{Records, tag};

                #[test]
                fn a_sugar_body_is_the_rec_then_four_text_records_in_order() {
                    let texts = ["env", "key", "VAR", "the variable"];
                    let body = sugar_body(SUGAR_ROLE_FILL, SUGAR_ALIAS, texts).unwrap();
                    assert_eq!(body[..4], SUGAR_ROLE_FILL.to_ne_bytes());
                    assert_eq!(body[4..8], SUGAR_ALIAS.to_ne_bytes());
                    let read: Vec<&str> = Records::new(&body[8..])
                        .map(|r| {
                            let r = r.unwrap();
                            assert_eq!(r.tag, tag::TEXT);
                            r.text().unwrap()
                        })
                        .collect();
                    assert_eq!(read, texts);
                }

                #[test]
                fn an_empty_shown_text_is_still_a_record() {
                    let body =
                        sugar_body(SUGAR_ROLE_PATH, 0, ["file", "path", "", "the file"]).unwrap();
                    assert_eq!(Records::new(&body[8..]).count(), 4);
                }

                #[test]
                fn the_kind_states_its_numbers() {
                    assert_eq!(KIND, crate::types::KindCode::Secret);
                    assert_eq!(ABI, crate::versions::SECRET);
                    assert_eq!(ALL, M_RESOLVE);
                    assert_ne!(FP, 0, "kind! computes the fingerprint");
                }
            }
        }
    }
}
