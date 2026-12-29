// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The transport codec's tests: the `offer` answer and the whole answer grammar of a session call.

mod offer {
    use super::super::*;
    use crate::records::Reply;
    use crate::transport::ROLE_DATAGRAM;

    /// One `offer` answer's records, written by the codec's own writer.
    fn answer(f: impl FnOnce(&mut Reply) -> Result<(), Full>) -> Reply {
        let mut out = Reply::new();
        f(&mut out).expect("the test answer fits");
        out
    }

    fn decode(out: &Reply, role: u32) -> Result<Offer, RecErr> {
        offer_from(Records::new(out.as_bytes()), role)
    }

    fn alpn(offer: &Offer) -> Vec<&str> {
        offer.alpn.iter().map(|id| &**id).collect()
    }

    fn defaults(offer: &Offer) -> Vec<(&str, &str)> {
        offer
            .defaults
            .iter()
            .map(|(name, value)| (&**name, &**value))
            .collect()
    }

    /// R6b (busbar#256): an EV_PATH argument is exactly one record, tag 0x0117, body PathRec + address text.
    #[test]
    fn a_path_event_argument_is_one_event_path_record() {
        use crate::transport::PathRec;
        let mut out = Reply::new();
        encode_path(&mut out, 7, 3, "192.0.2.1:4000").expect("fits");
        let mut recs = Records::new(out.as_bytes());
        let rec = recs.next().expect("one record").expect("well framed");
        assert_eq!(rec.tag, 0x0117);
        let (p, tail) = rec.pod_tail::<PathRec>().expect("PathRec then tail");
        assert_eq!((p.path, p.flags), (7, 3));
        assert_eq!(tail, b"192.0.2.1:4000");
        assert!(recs.next().is_none(), "the argument is exactly one record");
    }

    /// R6b (busbar#256): an EV_KEYING argument is exactly one record, tag 0x0118, body KeyingRec + material.
    #[test]
    fn a_keying_event_argument_is_one_event_keying_record() {
        use crate::transport::KeyingRec;
        let mut out = Reply::new();
        encode_keying(&mut out, 9, 1, &[0xAB; 60]).expect("fits");
        let mut recs = Records::new(out.as_bytes());
        let rec = recs.next().expect("one record").expect("well framed");
        assert_eq!(rec.tag, 0x0118);
        let (k, tail) = rec.pod_tail::<KeyingRec>().expect("KeyingRec then tail");
        assert_eq!((k.path, k.profile), (9, 1));
        assert_eq!(tail, [0xAB; 60]);
        assert!(recs.next().is_none(), "the argument is exactly one record");
    }
    #[test]
    fn an_offer_reads_alpn_then_client_defaults() {
        let out = answer(|w| {
            w.put_text(tag::ALPN, "h2")?;
            w.put_text(tag::ALPN, "http/1.1")?;
            w.put_pair(generic::PAIR, "content-type", b"application/grpc")?;
            w.put_pair(generic::PAIR, "te", b"trailers")
        });
        let offer = decode(&out, ROLE_CLIENT).expect("a valid client offer");
        assert_eq!(alpn(&offer), ["h2", "http/1.1"]);
        assert_eq!(
            defaults(&offer),
            [("content-type", "application/grpc"), ("te", "trailers")]
        );
    }

    #[test]
    fn a_server_offer_is_alpn_only() {
        let out = answer(|w| w.put_text(tag::ALPN, "h2"));
        let offer = decode(&out, ROLE_SERVER).expect("a valid server offer");
        assert_eq!(alpn(&offer), ["h2"]);
        assert!(offer.defaults.is_empty());

        let out = answer(|w| {
            w.put_text(tag::ALPN, "h2")?;
            w.put_pair(generic::PAIR, "accept", b"*/*")
        });
        assert_eq!(decode(&out, ROLE_SERVER).err(), Some(RecErr::Size));
    }

    #[test]
    fn an_empty_answer_offers_no_alpn_on_either_side() {
        for role in [ROLE_SERVER, ROLE_CLIENT] {
            let offer = decode(&Reply::new(), role).expect("zero ALPN is a valid offer");
            assert!(offer.alpn.is_empty());
            assert!(offer.defaults.is_empty());
        }
    }

    #[test]
    fn alpn_ids_are_1_to_255_bytes_and_at_most_8() {
        let longest = "a".repeat(255);
        let out = answer(|w| w.put_text(tag::ALPN, &longest));
        assert_eq!(
            alpn(&decode(&out, ROLE_SERVER).expect("255 bytes")),
            [&*longest]
        );

        let too_long = "a".repeat(256);
        let out = answer(|w| w.put_text(tag::ALPN, &too_long));
        assert_eq!(decode(&out, ROLE_SERVER).err(), Some(RecErr::Size));

        let out = answer(|w| w.put_text(tag::ALPN, ""));
        assert_eq!(decode(&out, ROLE_CLIENT).err(), Some(RecErr::Size));

        let eight = answer(|w| (0..8).try_for_each(|_| w.put_text(tag::ALPN, "h2")));
        assert_eq!(
            decode(&eight, ROLE_SERVER).expect("eight ids").alpn.len(),
            8
        );
        let nine = answer(|w| (0..9).try_for_each(|_| w.put_text(tag::ALPN, "h2")));
        assert_eq!(decode(&nine, ROLE_SERVER).err(), Some(RecErr::Size));

        let out = answer(|w| w.put(tag::ALPN, &[0xFF]));
        assert_eq!(decode(&out, ROLE_SERVER).err(), Some(RecErr::Utf8));
    }

    #[test]
    fn defaults_are_at_most_8_lowercase_token_names_without_cr_or_lf() {
        let names = ["x-a!#$%&'*+-.^_`|~09", "accept"];
        let out = answer(|w| {
            names
                .iter()
                .try_for_each(|name| w.put_pair(generic::PAIR, name, b"v a l u e\t"))
        });
        let offer = decode(&out, ROLE_CLIENT).expect("token names");
        assert_eq!(defaults(&offer).len(), 2);

        for name in ["", "Accept", "x a", "x:a", "x\u{e9}"] {
            let out = answer(|w| w.put_pair(generic::PAIR, name, b"v"));
            assert_eq!(
                decode(&out, ROLE_CLIENT).err(),
                Some(RecErr::Size),
                "{name:?}"
            );
        }
        for value in [&b"a\rb"[..], b"a\nb", b"\r\n"] {
            let out = answer(|w| w.put_pair(generic::PAIR, "accept", value));
            assert_eq!(decode(&out, ROLE_CLIENT).err(), Some(RecErr::Size));
        }
        let out = answer(|w| w.put_pair(generic::PAIR, "accept", &[0xFF]));
        assert_eq!(decode(&out, ROLE_CLIENT).err(), Some(RecErr::Utf8));

        let empty_value = answer(|w| w.put_pair(generic::PAIR, "accept", b""));
        assert_eq!(
            defaults(&decode(&empty_value, ROLE_CLIENT).expect("an empty value")),
            [("accept", "")]
        );

        let eight = answer(|w| (0..8).try_for_each(|_| w.put_pair(generic::PAIR, "te", b"x")));
        assert_eq!(
            decode(&eight, ROLE_CLIENT)
                .expect("eight lines")
                .defaults
                .len(),
            8
        );
        let nine = answer(|w| (0..9).try_for_each(|_| w.put_pair(generic::PAIR, "te", b"x")));
        assert_eq!(decode(&nine, ROLE_CLIENT).err(), Some(RecErr::Size));
    }

    /// A NUL in a default line's value is refused as CR and LF are: no header value may carry it.
    #[test]
    fn fix1_a_default_value_with_a_nul_is_refused() {
        for value in [&b"a\0b"[..], b"\0", b"a\0"] {
            let out = answer(|w| w.put_pair(generic::PAIR, "accept", value));
            assert_eq!(decode(&out, ROLE_CLIENT).err(), Some(RecErr::Size));
        }
    }

    #[test]
    fn an_alpn_after_a_default_line_is_bad_records() {
        let out = answer(|w| {
            w.put_pair(generic::PAIR, "accept", b"*/*")?;
            w.put_text(tag::ALPN, "h2")
        });
        assert_eq!(decode(&out, ROLE_CLIENT).err(), Some(RecErr::Size));
    }

    /// §8.7 `offer`: any other role or tag is FAULT BadRecords, so the decoder never answers `Unknown` (which an
    /// adapter turns into UnknownTag).
    #[test]
    fn any_other_tag_or_role_is_bad_records() {
        for other in [
            tag::WIRE_PART,
            tag::D_PROTOCOL,
            generic::TEXT,
            generic::FACT,
        ] {
            let out = answer(|w| {
                w.put_text(tag::ALPN, "h2")?;
                w.put(other, &[0; 16])
            });
            assert_eq!(
                decode(&out, ROLE_CLIENT).err(),
                Some(RecErr::Size),
                "{other:#06x}"
            );
        }
        let out = answer(|w| w.put_text(tag::ALPN, "h2"));
        for role in [0, ROLE_DATAGRAM, 4] {
            assert_eq!(decode(&out, role).err(), Some(RecErr::Size), "role {role}");
        }
    }

    /// METRIC is allowed in any OK answer (§3); `decode_metrics` reads it, so the offer decoder passes over it.
    #[test]
    fn metric_records_are_left_to_decode_metrics() {
        let out = answer(|w| {
            w.put_text(tag::ALPN, "h2")?;
            w.put_metric(1, 1, 1.0, &[])?;
            w.put_pair(generic::PAIR, "accept", b"*/*")
        });
        let offer = decode(&out, ROLE_CLIENT).expect("METRIC is not an offer record");
        assert_eq!(alpn(&offer), ["h2"]);
        assert_eq!(defaults(&offer), [("accept", "*/*")]);
    }

    #[test]
    fn a_framing_error_is_returned_as_read() {
        let out = answer(|w| w.put_text(tag::ALPN, "h2"));
        let cut = &out.as_bytes()[..out.len() - 8];
        assert_eq!(
            offer_from(Records::new(cut), ROLE_SERVER).err(),
            Some(RecErr::Truncated)
        );
    }
}

mod session {
    use super::super::*;
    use crate::records::Full;
    use crate::records::Reply;
    use crate::transport::{
        CloseRec, E_BODY, PathReqRec, SecureRec, SendTo, StreamBody, StreamFlow, StreamHead,
        StreamReset, WakeAt,
    };

    fn answer(f: impl FnOnce(&mut Reply) -> Result<(), Full>) -> Reply {
        let mut out = Reply::new();
        f(&mut out).expect("the test answer fits");
        out
    }

    /// One line per sink item, so a whole answer compares as one list.
    fn label(o: &TransportOut<'_>) -> String {
        match o {
            TransportOut::WirePart {
                stream,
                payload,
                bytes,
            } => format!(
                "wire {stream} {} {}",
                if *payload { "payload" } else { "control" },
                String::from_utf8_lossy(bytes)
            ),
            TransportOut::WireSealed {
                stream,
                slot,
                offset,
                len,
            } => format!("sealed {stream} slot={slot} {offset}+{len}"),
            TransportOut::WireEnd { stream, how, arg } => format!("wire-end {stream} {how} {arg}"),
            TransportOut::Session {
                multiplex,
                stream_window,
                conn_window,
            } => format!("session multiplex={multiplex} {stream_window} {conn_window}"),
            TransportOut::StreamBusy => "busy".into(),
            TransportOut::NoNewStreams => "no-new-streams".into(),
            TransportOut::Close { abort } => format!("close abort={abort}"),
            TransportOut::WakeAt(ns) => format!("wake {ns}"),
            TransportOut::Upgrade { protocol } => format!("upgrade {protocol}"),
            TransportOut::Leftover(b) => format!("leftover {}", String::from_utf8_lossy(b)),
            TransportOut::StreamHead {
                stream,
                end_stream,
                head,
            } => format!("head {stream} end={end_stream} recs={}", head.count()),
            TransportOut::SlabHead {
                stream,
                end_stream,
                slab,
            } => format!(
                "slab-head {stream} end={end_stream} pairs={}",
                slab.header().n_pairs
            ),
            TransportOut::StreamBody {
                stream,
                flags,
                bytes,
            } => format!(
                "body {stream} flags={flags} {}",
                String::from_utf8_lossy(bytes)
            ),
            TransportOut::StreamEnd(s) => format!("end {s}"),
            TransportOut::StreamReset {
                stream,
                code,
                not_processed,
            } => format!("reset {stream} {code} not_processed={not_processed}"),
            TransportOut::StreamTrailers { stream, pairs } => {
                format!("trailers {stream} pairs={}", pairs.count())
            }
            TransportOut::StreamOpened(s) => format!("opened {s}"),
            TransportOut::StreamFull(s) => format!("full {s}"),
            TransportOut::StreamWritable(s) => format!("writable {s}"),
            TransportOut::SendTo {
                path,
                secured,
                bytes,
            } => format!(
                "send {path} secured={secured} {}",
                String::from_utf8_lossy(bytes)
            ),
            TransportOut::Secure {
                path,
                role,
                alg,
                peer_fingerprint,
            } => format!("secure {path} {role} {alg} len={}", peer_fingerprint.len()),
            TransportOut::Rendezvous(d) => format!("rendezvous {d}"),
            TransportOut::PathTarget(a) => format!("target {a}"),
            TransportOut::PathProven { path } => format!("proven {path}"),
            TransportOut::PathBind { path, from } => format!("bind {path} from={from:?}"),
            TransportOut::Taken(n) => format!("taken {n}"),
        }
    }

    /// An `ingest` of an input longer than any answer here names: the tests of the other records.
    const INGEST: Call<'static> = Call::Ingest { input: u32::MAX };

    fn taken(w: &mut Reply, n: u32) -> Result<(), Full> {
        w.put_pod(tag::TAKEN, &U32Rec { value: n, _r: 0 })
    }

    /// One answer of a fresh session.
    fn run(out: &Reply, call: Call<'_>) -> Result<Vec<String>, Bad> {
        run_on(&mut Wire::new(), out, call)
    }

    /// One answer of the session whose output state is `wire`. These tests are about the other
    /// records: an `ingest` or `timer` answer that states no TAKEN is given its one (TAKEN 0, at the
    /// end) and the TAKEN item is left out of the list. The TAKEN rules are [`exact`]'s.
    fn run_on(wire: &mut Wire, out: &Reply, call: Call<'_>) -> Result<Vec<String>, Bad> {
        let stated;
        let out = if matches!(call, Call::Ingest { .. } | Call::Timer)
            && !Records::new(out.as_bytes()).any(|rec| rec.is_ok_and(|rec| rec.tag == tag::TAKEN))
        {
            stated = answer(|w| {
                for rec in Records::new(out.as_bytes()).flatten() {
                    w.put(rec.tag, rec.body)?;
                }
                taken(w, 0)
            });
            &stated
        } else {
            out
        };
        let mut seen = exact_on(wire, out, call)?;
        seen.retain(|item| !item.starts_with("taken "));
        Ok(seen)
    }

    /// One answer of a fresh session, as written: nothing added, nothing left out.
    fn exact(out: &Reply, call: Call<'_>) -> Result<Vec<String>, Bad> {
        exact_on(&mut Wire::new(), out, call)
    }

    fn exact_on(wire: &mut Wire, out: &Reply, call: Call<'_>) -> Result<Vec<String>, Bad> {
        let mut seen = Vec::new();
        decode(
            Records::new(out.as_bytes()),
            call,
            wire,
            &mut |o: TransportOut<'_>| seen.push(label(&o)),
        )?;
        Ok(seen)
    }

    /// `ingest` and `timer` answers must include exactly one `TAKEN` record bounded by
    /// the input byte length (0 for `timer`). Missing, duplicate, out-of-range, or
    /// unexpected `TAKEN` records fail with `GRAMMAR`.
    #[test]
    fn an_ingest_or_timer_answer_states_taken_once_within_its_input() {
        let five = answer(|w| taken(w, 5));
        for input in [5, 9] {
            assert_eq!(
                exact(&five, Call::Ingest { input }),
                Ok(vec!["taken 5".to_owned()])
            );
        }
        assert_eq!(exact(&five, Call::Ingest { input: 4 }), Err(GRAMMAR));
        // Missing: an empty answer, and one that says something else.
        assert_eq!(
            exact(&Reply::new(), Call::Ingest { input: 4 }),
            Err(GRAMMAR)
        );
        assert_eq!(exact(&Reply::new(), Call::Timer), Err(GRAMMAR));
        let wake = answer(|w| w.put_pod(tag::WAKE_AT, &WakeAt { mono_ns: 1 }));
        assert_eq!(exact(&wake, Call::Ingest { input: 4 }), Err(GRAMMAR));
        assert_eq!(exact(&wake, Call::Timer), Err(GRAMMAR));
        let twice = answer(|w| {
            taken(w, 1)?;
            taken(w, 1)
        });
        assert_eq!(exact(&twice, Call::Ingest { input: 4 }), Err(GRAMMAR));
        // It rides the answer wherever the session writes it.
        let ridden = answer(|w| {
            taken(w, 2)?;
            w.put_pod(tag::WAKE_AT, &WakeAt { mono_ns: 3 })
        });
        assert_eq!(
            exact(&ridden, Call::Ingest { input: 2 }),
            Ok(vec!["taken 2".to_owned(), "wake 3".to_owned()])
        );
        // A timer has no input.
        let none = answer(|w| taken(w, 0));
        assert_eq!(exact(&none, Call::Timer), Ok(vec!["taken 0".to_owned()]));
        assert_eq!(exact(&five, Call::Timer), Err(GRAMMAR));
        // Nowhere else.
        let emit = Call::Emit {
            piece: E_BODY,
            stream: 1,
            head: &[],
        };
        for call in [Call::Other, emit] {
            assert_eq!(exact(&none, call), Err(GRAMMAR));
        }
        let mut wire = Wire::new();
        assert_eq!(exact_on(&mut wire, &none, Call::Begin), Err(GRAMMAR));
    }

    fn part(w: &mut Reply, stream: u64, class: u32, bytes: &[u8]) -> Result<(), Full> {
        let rec = t::WirePart {
            stream,
            class,
            _r: 0,
        };
        w.put_pod_tail(tag::WIRE_PART, &rec, bytes)
    }

    fn sealed(w: &mut Reply, stream: u64, slot: u32, offset: u32, len: u32) -> Result<(), Full> {
        let rec = t::WireSealed {
            stream,
            slot,
            offset,
            len,
            _r: 0,
        };
        w.put_pod(tag::WIRE_SEALED, &rec)
    }

    fn end(w: &mut Reply, stream: u64, how: u32, arg: u32) -> Result<(), Full> {
        w.put_pod(tag::WIRE_END, &t::WireEnd { stream, how, arg })
    }

    /// An accepted connection's request on `stream`: the STREAM_HEAD that opens it.
    fn opened_by_head(wire: &mut Wire, stream: u64) {
        let head = head_with_status(200);
        let out = answer(|w| {
            let sh = StreamHead {
                stream,
                flags: SH_END_STREAM,
                _r: 0,
            };
            w.put_pod_tail(tag::STREAM_HEAD, &sh, head.as_bytes())
        });
        run_on(wire, &out, INGEST).expect("the request head");
    }

    /// One whole answer on an accepted connection: the engine gives a head, seven body bytes and the
    /// end; the session writes control, payload and one flushed end.
    #[test]
    fn a_whole_answer_reaches_the_sink_in_wire_order() {
        let mut wire = Wire::new();
        opened_by_head(&mut wire, 7);
        wire.asked(7, E_HEAD | E_BODY | t::E_END, 7, &[]);
        let out = answer(|w| {
            part(w, 0, t::WIRE_CONTROL, b"settings")?;
            part(w, 7, t::WIRE_CONTROL, b"head")?;
            part(w, 7, t::WIRE_PAYLOAD, b"payload")?;
            end(w, 7, t::END_FLUSH, 0)
        });
        let emit = Call::Emit {
            piece: E_HEAD | E_BODY | t::E_END,
            stream: 7,
            head: &[],
        };
        assert_eq!(
            run_on(&mut wire, &out, emit).expect("a whole answer"),
            [
                "wire 0 control settings",
                "wire 7 control head",
                "wire 7 payload payload",
                "wire-end 7 1 0"
            ]
        );
        assert_eq!(wire.open_streams(), 0);
    }

    /// A dialled request with one sealed header: the head spills its sealed mark between two control
    /// parts, and the engine is told where slot 0's bytes go. The transport never held the value.
    #[test]
    fn a_sealed_value_is_marked_in_order_with_the_parts_around_it() {
        let mut wire = Wire::new();
        // E_HEAD on stream 0 asks the session to open a stream; the head declared one 40-byte value.
        wire.asked(0, E_HEAD, 0, &[40]);
        let out = answer(|w| {
            w.put_pod(tag::STREAM_OPENED, &StreamFlow { stream: 3 })?;
            part(w, 3, t::WIRE_CONTROL, b"POST / HTTP/1.1\r\nx-api-key: ")?;
            sealed(w, 3, 0, 0, 40)?;
            part(w, 3, t::WIRE_CONTROL, b"\r\n\r\n")
        });
        let dial = Call::Emit {
            piece: E_HEAD,
            stream: 0,
            head: &[],
        };
        assert_eq!(
            run_on(&mut wire, &out, dial).expect("a sealed head"),
            [
                "opened 3",
                "wire 3 control POST / HTTP/1.1\r\nx-api-key: ",
                "sealed 3 slot=0 0+40",
                "wire 3 control \r\n\r\n"
            ]
        );
    }

    /// Each rule of the output rules the engine checks: the whole answer is refused, a valid prefix
    /// never reaches the sink, and the breach names its rule.
    #[test]
    fn a_breach_of_the_output_model_gives_the_sink_nothing_and_names_its_rule() {
        use crate::wire::Rule;
        type Build = fn(&mut Reply) -> Result<(), Full>;
        let cases: [(Rule, Build); 7] = [
            // L2: a part on a stream that is not open.
            (Rule::L2, |w| part(w, 9, t::WIRE_CONTROL, b"x")),
            // L3: payload on the connection's own stream.
            (Rule::L3, |w| part(w, 0, t::WIRE_PAYLOAD, b"x")),
            // L4: a second end for the stream.
            (Rule::L4, |w| {
                part(w, 7, t::WIRE_PAYLOAD, b"payload")?;
                end(w, 7, t::END_FLUSH, 0)?;
                end(w, 7, t::END_FLUSH, 0)
            }),
            // L6: fewer payload bytes than the body the engine gave.
            (Rule::L6, |w| {
                part(w, 7, t::WIRE_PAYLOAD, b"pay")?;
                end(w, 7, t::END_FLUSH, 0)
            }),
            // L7: a part after the connection's shutdown end.
            (Rule::L7, |w| {
                part(w, 7, t::WIRE_PAYLOAD, b"payload")?;
                end(w, 7, t::END_SHUTDOWN, 0)?;
                part(w, 0, t::WIRE_CONTROL, b"late")
            }),
            // L9: a sealed mark for a slot the engine never declared.
            (Rule::L9, |w| sealed(w, 7, 0, 0, 4)),
            // A malformed record: an empty part.
            (Rule::Record, |w| part(w, 7, t::WIRE_CONTROL, b"")),
        ];
        for (rule, build) in cases {
            let mut wire = Wire::new();
            opened_by_head(&mut wire, 7);
            wire.asked(7, E_HEAD | E_BODY | t::E_END, 7, &[]);
            let out = answer(|w| {
                part(w, 0, t::WIRE_CONTROL, b"must not escape")?;
                build(w)
            });
            let mut calls = 0;
            let error = decode(
                Records::new(out.as_bytes()),
                Call::Other,
                &mut wire,
                &mut |_| calls += 1,
            )
            .expect_err("a breach");
            assert!(
                matches!(error, Bad::Wire(breach) if breach.rule == rule),
                "{rule:?}: {error:?}"
            );
            assert_eq!(error.reason(), FaultReason::BadRecords(RecErr::Size));
            assert_eq!(calls, 0, "{rule:?}: no valid prefix may escape");
        }
    }

    /// L5: a transport cannot declare an end the engine did not ask for.
    #[test]
    fn an_end_the_engine_did_not_ask_for_is_a_breach() {
        use crate::wire::Rule;
        let mut wire = Wire::new();
        opened_by_head(&mut wire, 7);
        wire.asked(7, E_HEAD | E_BODY, 7, &[]);
        let out = answer(|w| {
            part(w, 7, t::WIRE_PAYLOAD, b"payload")?;
            end(w, 7, t::END_FLUSH, 0)
        });
        let error = run_on(&mut wire, &out, Call::Other).expect_err("an early end");
        assert!(
            matches!(error, Bad::Wire(breach) if breach.rule == Rule::L5 && breach.stream == 7)
        );
        // END_FAILED is the transport's to state at any time.
        let mut wire = Wire::new();
        opened_by_head(&mut wire, 7);
        let failed = answer(|w| end(w, 7, t::END_FAILED, 11));
        assert_eq!(
            run_on(&mut wire, &failed, Call::Other).expect("a failed end"),
            ["wire-end 7 3 11"]
        );
    }

    /// `begin` states what the session is, exactly once and first; the windows are stated exactly when
    /// the session carries several lanes.
    #[test]
    fn begin_states_the_session_once_and_first() {
        let session = |flags: u32, stream_window: u32, conn_window: u32| {
            answer(|w| {
                w.put_pod(
                    tag::SESSION,
                    &t::SessionRec {
                        flags,
                        stream_window,
                        conn_window,
                        _r: 0,
                    },
                )
            })
        };
        assert_eq!(
            run(&session(0, 0, 0), Call::Begin).expect("one stream at a time"),
            ["session multiplex=false 0 0"]
        );
        assert_eq!(
            run(&session(t::S_MULTIPLEX, 65_535, 1 << 20), Call::Begin).expect("multiplexing"),
            ["session multiplex=true 65535 1048576"]
        );
        // No statement, a window without S_MULTIPLEX, S_MULTIPLEX without its windows, an unknown flag.
        assert_eq!(run(&answer(|_| Ok(())), Call::Begin), Err(GRAMMAR));
        assert_eq!(run(&session(0, 1, 0), Call::Begin), Err(GRAMMAR));
        assert_eq!(
            run(&session(t::S_MULTIPLEX, 0, 1), Call::Begin),
            Err(GRAMMAR)
        );
        assert_eq!(run(&session(2, 0, 0), Call::Begin), Err(GRAMMAR));
        // Not first, twice, or outside `begin`.
        let late = answer(|w| {
            w.put_pod(tag::WAKE_AT, &WakeAt { mono_ns: 1 })?;
            w.put_pod(
                tag::SESSION,
                &t::SessionRec {
                    flags: 0,
                    stream_window: 0,
                    conn_window: 0,
                    _r: 0,
                },
            )
        });
        assert_eq!(run(&late, Call::Begin), Err(GRAMMAR));
        let twice = answer(|w| {
            let rec = t::SessionRec {
                flags: 0,
                stream_window: 0,
                conn_window: 0,
                _r: 0,
            };
            w.put_pod(tag::SESSION, &rec)?;
            w.put_pod(tag::SESSION, &rec)
        });
        assert_eq!(run(&twice, Call::Begin), Err(GRAMMAR));
        assert_eq!(run(&session(0, 0, 0), INGEST), Err(GRAMMAR));
    }

    /// A dialled request sent as one set (head, body and end on stream 0) is answered whole in the
    /// answer that opens its stream: what the set said waits for STREAM_OPENED (fit 1, from `wire`).
    #[test]
    fn a_dialled_request_sent_as_one_set_ends_whole_in_the_answer_that_opened_it() {
        let mut wire = Wire::new();
        let pieces = E_HEAD | E_BODY | t::E_END;
        wire.asked(0, pieces, 2, &[]);
        let out = answer(|w| {
            w.put_pod(tag::STREAM_OPENED, &StreamFlow { stream: 7 })?;
            part(w, 7, t::WIRE_CONTROL, b"POST / HTTP/1.1\r\n\r\n")?;
            part(w, 7, t::WIRE_PAYLOAD, b"{}")?;
            end(w, 7, t::END_FLUSH, 0)
        });
        let dial = Call::Emit {
            piece: pieces,
            stream: 0,
            head: &[],
        };
        assert_eq!(
            run_on(&mut wire, &out, dial).expect("one set, one answer"),
            [
                "opened 7",
                "wire 7 control POST / HTTP/1.1\r\n\r\n",
                "wire 7 payload {}",
                "wire-end 7 1 0"
            ]
        );
        assert_eq!(wire.open_streams(), 0);
    }

    /// An upgraded connection's stream 1 is open from `begin`: the adopting transport writes its 101
    /// on it in the `begin` answer, after stating the session (fit 2, from `wire`).
    #[test]
    fn an_upgraded_sessions_stream_is_open_from_begin() {
        let out = answer(|w| {
            w.put_pod(
                tag::SESSION,
                &t::SessionRec {
                    flags: 0,
                    stream_window: 0,
                    conn_window: 0,
                    _r: 0,
                },
            )?;
            part(
                w,
                1,
                t::WIRE_CONTROL,
                b"HTTP/1.1 101 Switching Protocols\r\n\r\n",
            )
        });
        let mut adopted = Wire::new();
        adopted.adopt(1);
        assert_eq!(
            run_on(&mut adopted, &out, Call::Begin).expect("the adopted stream"),
            [
                "session multiplex=false 0 0",
                "wire 1 control HTTP/1.1 101 Switching Protocols\r\n\r\n"
            ]
        );
        // Without the adoption the same answer names a stream that is not open.
        let error = run(&out, Call::Begin).expect_err("not adopted");
        assert!(matches!(error, Bad::Wire(breach) if breach.stream == 1));
    }

    /// STREAM_BUSY answers only an `emit` that asks a dialled session to open a stream, alone;
    /// NO_NEW_STREAMS may come with anything.
    #[test]
    fn busy_answers_alone_and_only_a_stream_opening_emit() {
        let busy = answer(|w| w.put(tag::STREAM_BUSY, b""));
        let dial = Call::Emit {
            piece: E_HEAD,
            stream: 0,
            head: &[],
        };
        assert_eq!(run(&busy, dial).expect("busy"), ["busy"]);
        let on_a_stream = Call::Emit {
            piece: E_HEAD,
            stream: 5,
            head: &[],
        };
        for call in [INGEST, Call::Other, on_a_stream] {
            assert_eq!(run(&busy, call), Err(GRAMMAR));
        }
        let not_alone = answer(|w| {
            w.put(tag::STREAM_BUSY, b"")?;
            w.put(tag::NO_NEW_STREAMS, b"")
        });
        assert_eq!(run(&not_alone, dial), Err(GRAMMAR));
        let draining = answer(|w| {
            w.put(tag::NO_NEW_STREAMS, b"")?;
            w.put_pod(tag::WAKE_AT, &WakeAt { mono_ns: 5 })
        });
        assert_eq!(
            run(&draining, INGEST).expect("draining"),
            ["no-new-streams", "wake 5"]
        );
    }

    fn head_with_status(status: u32) -> Reply {
        answer(|w| {
            w.put_pod(
                generic::H_STATUS,
                &U32Rec {
                    value: status,
                    _r: 0,
                },
            )?;
            w.put_pair(generic::PAIR, "x-example-protocol", b"chat")
        })
    }

    /// The byte-stream records, the round-16 STREAM_FULL/STREAM_WRITABLE arms and a METRIC (passed over)
    /// reach the sink in answer order with their fields.
    #[test]
    fn every_answer_record_reaches_the_sink_in_order() {
        let head = head_with_status(200);
        let trailers = answer(|w| w.put_pair(generic::PAIR, "grpc-status", b"0"));
        let out = answer(|w| {
            part(w, 0, t::WIRE_CONTROL, b"preface")?;
            w.put_pod(tag::WAKE_AT, &WakeAt { mono_ns: 99 })?;
            w.put_metric(1, 0, 1.0, &[])?;
            let sh = StreamHead {
                stream: 3,
                flags: SH_END_STREAM,
                _r: 0,
            };
            w.put_pod_tail(tag::STREAM_HEAD, &sh, head.as_bytes())?;
            let sb = StreamBody {
                stream: 3,
                flags: 0,
                _r: 0,
            };
            w.put_pod_tail(tag::STREAM_BODY, &sb, b"bytes")?;
            w.put_pod_tail(
                tag::STREAM_TRAILERS,
                &StreamFlow { stream: 3 },
                trailers.as_bytes(),
            )?;
            w.put_pod(tag::STREAM_END, &StreamFlow { stream: 3 })?;
            w.put_pod(
                tag::STREAM_RESET,
                &StreamReset {
                    stream: 5,
                    code: 8,
                    flags: t::RESET_NOT_PROCESSED,
                },
            )?;
            w.put_pod(tag::STREAM_OPENED, &StreamFlow { stream: 7 })?;
            w.put_pod(tag::STREAM_FULL, &StreamFlow { stream: 7 })?;
            w.put_pod(tag::STREAM_WRITABLE, &StreamFlow { stream: 9 })?;
            w.put_pod(
                tag::CLOSE,
                &CloseRec {
                    how: CLOSE_ABORT,
                    _r: 0,
                },
            )
        });
        let want = [
            "wire 0 control preface",
            "wake 99",
            "head 3 end=true recs=2",
            "body 3 flags=0 bytes",
            "trailers 3 pairs=1",
            "end 3",
            "reset 5 8 not_processed=true",
            "opened 7",
            "full 7",
            "writable 9",
            "close abort=true",
        ];
        assert_eq!(run(&out, INGEST).expect("a good answer"), want);
    }

    /// C-MSG-FLAGS (adapter arm): MSG_TEXT/MSG_BINARY and MSG_FIN cross a fragmented message unchanged; FIN
    /// alone, TEXT with BINARY, or an unknown bit is FAULT BadRecords.
    #[test]
    fn message_flags_cross_a_fragmented_message() {
        let body = |flags: u32, text: &'static [u8]| {
            move |w: &mut Reply| {
                w.put_pod_tail(
                    tag::STREAM_BODY,
                    &StreamBody {
                        stream: 1,
                        flags,
                        _r: 0,
                    },
                    text,
                )
            }
        };
        let out = answer(|w| {
            body(MSG_TEXT, b"he")(w)?;
            body(MSG_TEXT, b"ll")(w)?;
            body(MSG_TEXT | MSG_FIN, b"o")(w)?;
            body(MSG_BINARY | MSG_FIN, b"z")(w)
        });
        assert_eq!(
            run(
                &out,
                Call::Emit {
                    piece: E_BODY,
                    stream: 1,
                    head: b""
                }
            )
            .expect("a message"),
            [
                "body 1 flags=1 he",
                "body 1 flags=1 ll",
                "body 1 flags=5 o",
                "body 1 flags=6 z"
            ]
        );
        for flags in [MSG_FIN, MSG_TEXT | MSG_BINARY, MSG_TEXT | 8] {
            let out = answer(|w| body(flags, b"x")(w));
            assert_eq!(run(&out, INGEST), Err(GRAMMAR), "flags {flags}");
        }
    }

    /// `UPGRADE` + `LEFTOVER` is accepted only as the sole answer to `emit(E_HEAD)` carrying `H_STATUS(101)`.
    #[test]
    fn upgrade_is_taken_only_as_the_answer_to_a_101_head() {
        let switching = head_with_status(101);
        let ok = head_with_status(200);
        let upgrade = answer(|w| {
            w.put_text(tag::UPGRADE, "websocket")?;
            w.put(tag::LEFTOVER, b"first")
        });
        let on_101 = Call::Emit {
            piece: E_HEAD,
            stream: 1,
            head: switching.as_bytes(),
        };
        assert_eq!(
            run(&upgrade, on_101).expect("the commit answer"),
            ["upgrade websocket", "leftover first"]
        );
        let elsewhere = [
            INGEST,
            Call::Begin,
            Call::Emit {
                piece: E_HEAD,
                stream: 1,
                head: ok.as_bytes(),
            },
            Call::Emit {
                piece: E_BODY,
                stream: 1,
                head: switching.as_bytes(),
            },
        ];
        for call in elsewhere {
            assert_eq!(run(&upgrade, call), Err(GRAMMAR));
        }
        let written = answer(|w| {
            part(w, 0, t::WIRE_CONTROL, b"HTTP/1.1 101")?;
            w.put_text(tag::UPGRADE, "websocket")
        });
        let trailing = answer(|w| {
            w.put_text(tag::UPGRADE, "websocket")?;
            w.put(tag::LEFTOVER, b"a")?;
            w.put(tag::LEFTOVER, b"b")
        });
        let stray = answer(|w| w.put(tag::LEFTOVER, b"a"));
        for bad in [&written, &trailing, &stray] {
            assert_eq!(run(bad, on_101), Err(GRAMMAR));
        }
        // RFC 8441 Extended CONNECT / RFC 9297 WebTransport: 200 OK with H_METHOD("CONNECT") allows UPGRADE.
        let mut connect_ok = Reply::new();
        connect_ok.put_text(generic::H_METHOD, "CONNECT").unwrap();
        connect_ok
            .put_pod(generic::H_STATUS, &U32Rec { value: 200, _r: 0 })
            .unwrap();
        let on_connect_200 = Call::Emit {
            piece: E_HEAD,
            stream: 1,
            head: connect_ok.as_bytes(),
        };
        assert_eq!(
            run(&upgrade, on_connect_200).expect("extended CONNECT 200 upgrade"),
            ["upgrade websocket", "leftover first"]
        );
    }

    /// The whole answer is checked before the sink sees an item: a good part before a bad CLOSE gives the
    /// sink nothing, so core never writes a half-answer.
    #[test]
    fn a_bad_answer_gives_the_sink_nothing() {
        let out = answer(|w| {
            part(w, 0, t::WIRE_CONTROL, b"preface")?;
            w.put_pod(tag::CLOSE, &CloseRec { how: 9, _r: 0 })
        });
        let mut items = 0;
        let got = decode(
            Records::new(out.as_bytes()),
            INGEST,
            &mut Wire::new(),
            &mut |_: TransportOut<'_>| items += 1,
        );
        assert_eq!((got, items), (Err(GRAMMAR), 0));
    }

    /// The datagram answers decode with their §8.7 rules: SECURE's tail is exactly its non-zero digest,
    /// PATH_TARGET is one address text, PATH_PROVEN and PATH_BIND have from = 0, SEND_TO knows only
    /// DG_SECURED. D-MEDIA-GENERIC-PATH: the retired check-credential and candidate tags are unknown.
    #[test]
    fn datagram_answers_decode_with_their_rules() {
        let out = answer(|w| {
            w.put_pod_tail(
                tag::SEND_TO,
                &SendTo {
                    path: 2,
                    flags: DG_SECURED,
                },
                b"sealed",
            )?;
            let sec = SecureRec {
                path: 2,
                role: 1,
                alg: 1,
                digest_len: 32,
            };
            w.put_pod_tail(tag::SECURE, &sec, &[0xAB; 32])?;
            w.put_text(tag::PATH_TARGET, "192.0.2.1:4000")?;
            w.put_pod(tag::PATH_PROVEN, &PathReqRec { path: 2, from: 0 })?;
            w.put_text(tag::RENDEZVOUS, "v=0")?;
            w.put_pod(tag::PATH_BIND, &PathReqRec { path: 2, from: 0 })?;
            w.put_pod(tag::PATH_REBIND, &PathReqRec { path: 4, from: 2 })
        });
        assert_eq!(
            run(&out, Call::Other).expect("a good answer"),
            [
                "send 2 secured=true sealed",
                "secure 2 1 1 len=32",
                "target 192.0.2.1:4000",
                "proven 2",
                "rendezvous v=0",
                "bind 2 from=None",
                "bind 4 from=Some(2)",
            ]
        );
        let bad: [Reply; 5] = [
            answer(|w| {
                let sec = SecureRec {
                    path: 2,
                    role: 1,
                    alg: 1,
                    digest_len: 0,
                };
                w.put_pod_tail(tag::SECURE, &sec, b"")
            }),
            answer(|w| {
                let sec = SecureRec {
                    path: 2,
                    role: 1,
                    alg: 1,
                    digest_len: 32,
                };
                w.put_pod_tail(tag::SECURE, &sec, &[0xAB; 31])
            }),
            answer(|w| w.put_pod(tag::PATH_PROVEN, &PathReqRec { path: 2, from: 1 })),
            answer(|w| w.put_pod(tag::PATH_BIND, &PathReqRec { path: 2, from: 1 })),
            answer(|w| w.put_pod_tail(tag::SEND_TO, &SendTo { path: 2, flags: 2 }, b"x")),
        ];
        for (i, out) in bad.iter().enumerate() {
            assert_eq!(run(out, Call::Other), Err(GRAMMAR), "case {i}");
        }
        // The retired connectivity-check items are no answer of this kind any more.
        for gone in [0x0110_u16, 0x0111] {
            let out = answer(|w| w.put_text(gone, "x"));
            assert_eq!(run(&out, Call::Other), Err(Bad::Tag(gone)), "{gone:#06x}");
        }
    }

    /// A tag outside the transport answer table (here the `offer` tag ALPN) is FAULT UnknownTag, not
    /// BadRecords; a reserved field that is not 0 is BadRecords(Reserved).
    #[test]
    fn a_foreign_tag_is_unknown_and_a_reserved_field_is_checked() {
        let alpn = answer(|w| w.put_text(tag::ALPN, "h2"));
        assert_eq!(run(&alpn, INGEST), Err(Bad::Tag(tag::ALPN)));
        assert_eq!(
            Bad::Tag(tag::ALPN).reason(),
            FaultReason::UnknownTag(tag::ALPN)
        );
        let close = answer(|w| {
            w.put_pod(
                tag::CLOSE,
                &CloseRec {
                    how: CLOSE_GRACEFUL,
                    _r: 1,
                },
            )
        });
        assert_eq!(run(&close, INGEST), Err(Bad::Rec(RecErr::Reserved)));
        // A retired record is a fault for ever: the plain write of transport 1 has no meaning in 2.0.
        let write = answer(|w| w.put(0x0100, b"bytes with no label"));
        assert_eq!(run(&write, INGEST), Err(Bad::Tag(0x0100)));
        // And a reset knows one flag only.
        let reset = answer(|w| {
            w.put_pod(
                tag::STREAM_RESET,
                &StreamReset {
                    stream: 5,
                    code: 8,
                    flags: 2,
                },
            )
        });
        assert_eq!(run(&reset, INGEST), Err(GRAMMAR));
    }

    #[test]
    fn single_pass_batch_supports_peek_overflow_and_owned_fallback() {
        let mut wire = Wire::new();
        opened_by_head(&mut wire, 7);
        let out = answer(|w| {
            for i in 0..(HELD + 5) {
                let sb = StreamBody {
                    stream: 7,
                    flags: 0,
                    _r: 0,
                };
                w.put_pod_tail(tag::STREAM_BODY, &sb, &[i as u8])?;
            }
            w.put_pod(tag::STREAM_END, &StreamFlow { stream: 7 })?;
            taken(w, 64)
        });
        let mut batch = decode_batch(
            Records::new(out.as_bytes()),
            Call::Ingest { input: 64 },
            &mut wire,
        )
        .expect("single-pass overflow batch");
        assert_eq!(batch.len(), HELD + 7);
        assert!(matches!(
            batch.peek(),
            Some(TransportOut::StreamBody { stream: 7, bytes, .. }) if *bytes == [0u8].as_slice()
        ));
        let first = batch.next().expect("first");
        assert!(matches!(
            first,
            TransportOut::StreamBody { stream: 7, bytes, .. } if bytes == [0u8].as_slice()
        ));
        let mut owned = Vec::new();
        batch.into_owned_remaining(|item| Some(label(&item)), &mut owned);
        assert!(batch.is_empty());
        assert_eq!(owned.len(), HELD + 6);
        assert_eq!(owned[owned.len() - 2], "end 7");
        assert_eq!(owned[owned.len() - 1], "taken 64");
    }

    #[test]
    fn decode_unwalked_fuses_envelope_and_transport_validation() {
        use crate::host_side::answer::{Answer, DeferredAnswer};
        use crate::records::TokenRec;
        use crate::types::Status;

        let valid = answer(|w| {
            w.put_pod(
                tag::SESSION,
                &t::SessionRec {
                    flags: 0,
                    stream_window: 0,
                    conn_window: 0,
                    _r: 0,
                },
            )
        });
        let mut opener_bytes = Reply::new();
        opener_bytes
            .put_pod(
                generic::TOKEN,
                &TokenRec {
                    token: (1 << 63) | 1,
                },
            )
            .expect("token");
        opener_bytes.put_records(&valid).expect("session");
        let Ok(DeferredAnswer::Unwalked(unwalked)) =
            Answer::deferred_opener(Status::OK, opener_bytes.as_bytes())
        else {
            panic!("deferred OK opener");
        };
        let mut wire = Wire::new();
        let batch = decode_unwalked_batch(unwalked, Call::Begin, &mut wire).expect("valid opener");
        assert_eq!(batch.len(), 1);
        assert!(matches!(
            batch.peek(),
            Some(TransportOut::Session {
                multiplex: false,
                ..
            })
        ));

        // Forged TOKEN on a non-opener is rejected as an Envelope fault (outranks transport fault).
        let Ok(DeferredAnswer::Unwalked(unwalked)) =
            Answer::deferred(Status::OK, opener_bytes.as_bytes())
        else {
            panic!("deferred OK non-opener");
        };
        let err =
            decode_unwalked_batch(unwalked, INGEST, &mut Wire::new()).expect_err("forged token");
        assert_eq!(
            err,
            DecodeUnwalkedErr::Envelope(FaultReason::UnknownTag(generic::TOKEN))
        );

        // Wire breach delivers nothing to sink.
        let breach = answer(|w| part(w, 9, t::WIRE_CONTROL, b"unopened"));
        let Ok(DeferredAnswer::Unwalked(unwalked)) =
            Answer::deferred(Status::OK, breach.as_bytes())
        else {
            panic!("deferred OK");
        };
        let mut delivered = 0usize;
        let err = decode_unwalked(unwalked, Call::Other, &mut Wire::new(), &mut |_| {
            delivered += 1;
        })
        .expect_err("wire breach");
        assert_eq!(delivered, 0);
        assert!(matches!(err, DecodeUnwalkedErr::Transport(Bad::Wire(_))));
    }

    /// One whole message in one sole slab: decoded without a batch, and as its batch would say it.
    #[cfg(feature = "answer-slab")]
    mod whole {
        use super::*;
        use crate::host_side::answer::DeferredAnswer;
        use crate::records::TokenRec;
        use crate::slab::{SlabBuilder, flags as sf, known_header, method, op};
        use crate::types::Status;

        const CALL: Call<'static> = Call::Ingest { input: 64 };

        fn session() -> Wire {
            Wire::new().with_answer_slab(true)
        }

        /// An `ingest` answer that states a head and what `state` adds to it.
        fn head(taken: u32, state: impl FnOnce(&mut SlabBuilder<'static>)) -> Reply {
            let mut b = SlabBuilder::new(op::TRANSPORT_INGEST);
            b.taken(taken)
                .stream(5)
                .flag(sf::T_HEAD)
                .method(method::POST);
            state(&mut b);
            answer(|w| b.finish_raw(w))
        }

        /// The same with a body and the stream's end: a whole message.
        fn whole(taken: u32, state: impl FnOnce(&mut SlabBuilder<'static>)) -> Reply {
            head(taken, |b| {
                b.flag(sf::T_STREAM_END).body(b"{}");
                state(b);
            })
        }

        fn deferred(out: &[u8]) -> Unwalked<'_> {
            match Answer::deferred(Status::OK, out) {
                Ok(DeferredAnswer::Unwalked(unwalked)) => unwalked,
                _ => panic!("an OK answer is left to its decoder"),
            }
        }

        fn batched(
            wire: &mut Wire,
            out: &[u8],
            call: Call<'_>,
        ) -> Result<Vec<String>, DecodeUnwalkedErr> {
            let batch = decode_unwalked_batch(deferred(out), call, wire)?;
            Ok(batch.map(|item| label(&item)).collect())
        }

        /// What the direct decode says, told as the items of a batch.
        fn direct(
            wire: &mut Wire,
            out: &[u8],
            call: Call<'_>,
        ) -> Result<Option<Vec<String>>, DecodeUnwalkedErr> {
            let Some(whole) = decode_unwalked_whole(&deferred(out), call, wire)? else {
                return Ok(None);
            };
            let stream = whole.stream;
            let items = [
                TransportOut::Taken(whole.taken),
                TransportOut::SlabHead {
                    stream,
                    end_stream: false,
                    slab: whole.slab,
                },
                TransportOut::StreamBody {
                    stream,
                    flags: 0,
                    bytes: whole.body,
                },
                TransportOut::StreamEnd(stream),
            ];
            Ok(Some(items.iter().map(label).collect()))
        }

        #[test]
        fn a_whole_message_is_what_its_batch_holds() {
            let shapes = [
                ("plain", whole(64, |_| {})),
                ("no byte taken", whole(0, |_| {})),
                (
                    "a path",
                    whole(64, |b| {
                        b.path("/v1/chat?key=k");
                    }),
                ),
                (
                    "a secret body",
                    whole(64, |b| {
                        b.path("/").body_secret(b"{\"k\":1}");
                    }),
                ),
                (
                    "an empty body",
                    whole(64, |b| {
                        b.body(b"");
                    }),
                ),
                (
                    "an empty secret body",
                    whole(64, |b| {
                        b.body_secret(b"");
                    }),
                ),
                (
                    "pairs and facts",
                    whole(64, |b| {
                        b.path("/")
                            .fact_text(u32::from(generic::H_SCHEME), "https")
                            .pair_known(known_header::HOST, b"api.example", 0)
                            .pair("authorization", b"Bearer k", 0);
                    }),
                ),
            ];
            for (what, out) in &shapes {
                let (mut one, mut other) = (session(), session());
                let items = batched(&mut other, out.as_bytes(), CALL).expect("a valid slab");
                assert_eq!(items.len(), 4, "{what}: {items:?}");
                let told = direct(&mut one, out.as_bytes(), CALL);
                assert_eq!(told, Ok(Some(items)), "{what}");
                assert_eq!((one.open_streams(), other.open_streams()), (1, 1), "{what}");

                // A dialled session's streams open when they are announced, not at their head.
                let (mut one, mut other) = (session(), session());
                one.asked(0, E_HEAD | t::E_END, 0, &[]);
                other.asked(0, E_HEAD | t::E_END, 0, &[]);
                assert!(direct(&mut one, out.as_bytes(), CALL).is_ok(), "{what}");
                assert!(batched(&mut other, out.as_bytes(), CALL).is_ok(), "{what}");
                assert_eq!((one.open_streams(), other.open_streams()), (0, 0), "{what}");
            }
        }

        /// The checks of a sole slab, each case breaking the ones after its own too, so the answer says which
        /// came first. Whichever refuses, no stream was noted and the batch says the same.
        #[test]
        fn a_refused_whole_message_names_the_first_check_it_broke() {
            let refused = |wire: fn() -> Wire, out: &[u8], call: Call<'_>| {
                let (mut one, mut other) = (wire(), wire());
                let err = direct(&mut one, out, call).expect_err("refused");
                assert_eq!(batched(&mut other, out, call), Err(err));
                assert_eq!((one.open_streams(), other.open_streams()), (0, 0));
                err
            };
            let transport = DecodeUnwalkedErr::Transport;
            // One byte more than the call gave, in a record the validator refuses, with one more behind it.
            let over = whole(65, |_| {});
            let mut invalid = over.as_bytes().to_vec();
            invalid[8] = 2; // the slab's version
            let mut followed = Reply::new();
            followed.put_records(&over).expect("fits");
            taken(&mut followed, 1).expect("fits");
            let mut trailing = followed.as_bytes().to_vec();
            trailing[8] = 2;

            let sole = refused(Wire::new, &trailing, Call::Other);
            assert_eq!(sole, transport(GRAMMAR));
            let negotiated = refused(Wire::new, &invalid, Call::Other);
            assert_eq!(negotiated, transport(Bad::Tag(generic::ANSWER_SLAB)));
            let valid = refused(session, &invalid, Call::Other);
            assert_eq!(valid, transport(Bad::Rec(RecErr::Reserved)));
            for call in [Call::Other, Call::Timer, Call::Begin] {
                assert_eq!(refused(session, over.as_bytes(), call), transport(GRAMMAR));
            }
            for input in [0, 63, 64] {
                let call = Call::Ingest { input };
                assert_eq!(refused(session, over.as_bytes(), call), transport(GRAMMAR));
            }

            // What the envelope refuses outranks all of them.
            let mut forged = Reply::new();
            forged.put_records(&over).expect("fits");
            let token = TokenRec {
                token: (1 << 63) | 1,
            };
            forged.put_pod(generic::TOKEN, &token).expect("fits");
            let unknown = FaultReason::UnknownTag(generic::TOKEN);
            assert_eq!(
                refused(Wire::new, forged.as_bytes(), Call::Other),
                DecodeUnwalkedErr::Envelope(unknown)
            );
        }

        /// Everything else is the batch's to decode or refuse, and nothing of it was noted on the way.
        #[test]
        fn another_shape_is_left_to_the_batch() {
            let ended = |bits: u32| {
                whole(64, move |b| {
                    b.flag(bits);
                })
            };
            let shapes = [
                (
                    "no body",
                    head(64, |b| {
                        b.flag(sf::T_STREAM_END);
                    }),
                ),
                (
                    "no end",
                    head(64, |b| {
                        b.body(b"{}");
                    }),
                ),
                (
                    "an end in the head",
                    head(64, |b| {
                        b.flag(sf::T_END_STREAM);
                    }),
                ),
                ("no new streams", ended(sf::T_NO_NEW_STREAMS)),
                ("a close", ended(sf::T_CLOSE_GRACEFUL)),
                (
                    "a timer",
                    whole(64, |b| {
                        b.wake_at(9);
                    }),
                ),
                (
                    "another body",
                    whole(64, |b| {
                        b.stream_body(5, 0, b"more");
                    }),
                ),
                (
                    "an ext record",
                    whole(64, |b| {
                        b.method_str("PROPFIND");
                    }),
                ),
                ("plain records", answer(|w| taken(w, 3))),
            ];
            for (what, out) in &shapes {
                let mut wire = session();
                assert_eq!(direct(&mut wire, out.as_bytes(), CALL), Ok(None), "{what}");
                assert_eq!(wire.open_streams(), 0, "{what}");
                assert!(batched(&mut wire, out.as_bytes(), CALL).is_ok(), "{what}");
            }
            let cut = whole(64, |_| {});
            for bytes in [&[][..], &cut.as_bytes()[..40]] {
                let mut wire = session();
                assert_eq!(direct(&mut wire, bytes, CALL), Ok(None));
                assert!(batched(&mut wire, bytes, CALL).is_err());
                assert_eq!(wire.open_streams(), 0);
            }
        }

        #[test]
        fn direct_emit_slab_matches_batch_and_leaves_other_shapes_untouched() {
            let emit_call = |stream: u64| Call::Emit {
                piece: t::E_HEAD | t::E_BODY | t::E_END,
                stream,
                head: &[],
            };
            let dial_wire = || {
                let mut w = session();
                w.asked(0, t::E_HEAD | t::E_BODY | t::E_END, 2, &[]);
                w
            };
            let mut fast = SlabBuilder::new(op::TRANSPORT_EMIT);
            fast.stream_opened(1)
                .wire_control(1, b"POST / HTTP/1.1\r\n\r\n")
                .wire_payload(1, b"{}")
                .wire_end(1, t::END_FLUSH, 0);
            let fast_out = answer(|w| fast.finish_raw(w));

            let (mut w_direct, mut w_batch) = (dial_wire(), dial_wire());
            let got =
                decode_unwalked_emit(&deferred(fast_out.as_bytes()), emit_call(0), &mut w_direct)
                    .expect("direct emit ok")
                    .expect("fast emit shape");
            assert_eq!(got.slab.parts().len(), 4);
            let batch_items =
                batched(&mut w_batch, fast_out.as_bytes(), emit_call(0)).expect("batch emit ok");
            assert_eq!(batch_items.len(), 4);
            assert_eq!(w_direct.open_streams(), w_batch.open_streams());

            // Non-zero flags fall back cleanly without touching wire.
            let mut closing = SlabBuilder::new(op::TRANSPORT_EMIT);
            closing
                .flag(sf::T_CLOSE_GRACEFUL)
                .stream_opened(1)
                .wire_control(1, b"POST / HTTP/1.1\r\n\r\n")
                .wire_payload(1, b"{}")
                .wire_end(1, t::END_FLUSH, 0);
            let close_out = answer(|w| closing.finish_raw(w));
            let mut w_other = dial_wire();
            assert!(
                decode_unwalked_emit(&deferred(close_out.as_bytes()), emit_call(0), &mut w_other)
                    .expect("no error")
                    .is_none()
            );
            assert_eq!(w_other.open_streams(), 0);
            assert!(batched(&mut w_other, close_out.as_bytes(), emit_call(0)).is_ok());

            // Envelope fault outranks emit decoding.
            let mut forged = Reply::new();
            forged.put_records(&fast_out).expect("fits");
            let token = TokenRec {
                token: (1 << 63) | 1,
            };
            forged.put_pod(generic::TOKEN, &token).expect("fits");
            let mut w_bad = dial_wire();
            let err = decode_unwalked_emit(&deferred(forged.as_bytes()), emit_call(0), &mut w_bad)
                .expect_err("forged token refused");
            assert_eq!(
                err,
                DecodeUnwalkedErr::Envelope(FaultReason::UnknownTag(generic::TOKEN))
            );
        }
    }
}
