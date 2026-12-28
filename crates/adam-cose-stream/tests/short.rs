//! The short form (ADR-0006 of this repository): the round trip, each part of the request it signs, the refusals, and the
//! vectors in `vectors/cose-signatures/short.json`.
//!
//! The file is never edited by hand. To write it again (Ed25519 is deterministic, so the bytes do not change):
//!
//! ```sh
//! cargo test -p adam-cose-stream --test short -- --ignored write_the_vectors
//! ```

use adam_cose_stream::cbor::{encode, get, int, strict, text};
use adam_cose_stream::short::{PACKED, TYPES, USE_MESSAGE, USE_STREAM};
use adam_cose_stream::{
    Alg, Context, Encoded, Error, Expect, Incoming, Key, Keys, Kind, Mode, Params, ShortParams,
    StreamBody, StreamConfig, Verified, encode_message, encode_short_message, encode_short_stream,
    encode_stream, to_be_signed,
};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ciborium::Value;
use serde_json::{Value as J, json};

const NOW: i64 = 1_795_000_000;
const MEDIA: &str = "application/vnd.another.cose+cbor-seq; v=1";
const COMPACT: &str = "application/vnd.cratestack.compact+cbor";
/// A made-up seed. It guards nothing.
const SEED: [u8; 32] = [7; 32];
const KID: [u8; 8] = [0xed; 8];
const NONCE: [u8; 8] = [5; 8];
const BODY: &[u8] = b"\xa1\x00\x01";

fn pair() -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&SEED).unwrap()
}

fn key() -> Key {
    Key {
        ed25519: true,
        public: pair().public_key().as_ref().to_vec(),
    }
}

fn sign(m: &[u8]) -> Vec<u8> {
    pair().sign(m).as_ref().to_vec()
}

fn context() -> Context<'static> {
    Context {
        audience: "https://api.example.test",
        method: "POST",
        path: "/rpc/procedure.getThread",
        query: Some("a=1"),
        contract: Some("SbzzP4qhQoo"),
    }
}

fn expect() -> Expect<'static> {
    let c = context();
    Expect {
        media_type: MEDIA,
        audience: c.audience,
        method: c.method,
        path: c.path,
        query: c.query,
        contract: c.contract,
        now: NOW,
        max_lifetime: 900,
        max_total: 1 << 20,
    }
}

fn params(content_type: &str) -> ShortParams<'_> {
    ShortParams {
        alg: Alg::Ed25519,
        context: context(),
        content_type,
        exp: NOW + 60,
        act_as: None,
    }
}

fn message(content_type: &str, data: &[u8]) -> Vec<u8> {
    encode_short_message(&sign, KID, NONCE, &params(content_type), data).body
}

fn stream(content_type: &str, data: &[u8]) -> Encoded {
    let p = params(content_type);
    encode_short_stream(&sign, KID, NONCE, &p, 32, Kind::Bytes, data)
}

fn data() -> Vec<u8> {
    (0..70).collect()
}

fn verify(bytes: &[u8], key: &Key, expect: &Expect<'_>) -> Result<Verified, Error> {
    Incoming::parse(bytes)?.verify(key, expect)
}

/// The refusal of a head, or `None` when it verified.
fn refusal(bytes: &[u8], expect: &Expect<'_>) -> Option<Error> {
    verify(bytes, &key(), expect).err()
}

fn read(encoded: &Encoded, body: &[u8], piece: usize) -> Result<Vec<u8>, Error> {
    let Verified::Stream(h) = verify(&encoded.header, &key(), &expect())? else {
        panic!("a stream")
    };
    let mut sb = StreamBody::new(h, key(), 1 << 20);
    let mut out = Vec::new();
    for part in body.chunks(piece) {
        for c in sb.push(part)? {
            out.extend(c);
        }
    }
    sb.finish()?;
    Ok(out)
}

/// A `COSE_Sign1` with the protected header `prot`, honestly signed for the request as a message.
fn signed(prot: &Value, payload: &[u8]) -> Vec<u8> {
    let prot = encode(prot).unwrap();
    let c = context();
    let aad = encode(&Value::Array(vec![
        int(1),
        int(USE_MESSAGE),
        int(-19),
        text(c.audience),
        text(c.method),
        text(c.path),
        text(c.query.unwrap()),
        text(c.contract.unwrap()),
    ]))
    .unwrap();
    let sig = sign(&to_be_signed(&prot, &aad, payload));
    encode(&Value::Array(vec![
        Value::Bytes(prot),
        Value::Map(vec![]),
        Value::Bytes(payload.to_vec()),
        Value::Bytes(sig),
    ]))
    .unwrap()
}

fn protected(claims: Vec<(i64, Value)>) -> Value {
    Value::Map(vec![
        (int(4), Value::Bytes(KID.to_vec())),
        (
            int(15),
            Value::Map(claims.into_iter().map(|(k, v)| (int(k), v)).collect()),
        ),
    ])
}

fn claims() -> Vec<(i64, Value)> {
    vec![
        (4, int(NOW + 60)),
        (7, Value::Bytes(NONCE.to_vec())),
        (-6, int(2)),
    ]
}

#[test]
fn a_message_round_trips_and_adds_about_a_hundred_bytes() {
    let body = message(COMPACT, BODY);
    assert_eq!(body.len() - BODY.len(), 102, "the bytes the envelope adds");
    let Ok(Verified::Message(m)) = verify(&body, &key(), &expect()) else {
        panic!("verified")
    };
    assert_eq!(m.body, BODY);
    assert_eq!(m.content_type, COMPACT);
    assert_eq!(m.config.keys, Some(Keys::Compact));
    assert_eq!(m.config.mode, Mode::Single);
    assert_eq!((m.exp, m.nonce), (NOW + 60, NONCE.to_vec()));
    // the same helper the forged cases below use writes the same bytes
    assert_eq!(signed(&protected(claims()), BODY), body);
}

#[test]
fn every_type_round_trips_as_a_number_or_as_text() {
    for t in TYPES.iter().map(|(_, t)| *t).chain(["text/x-own; a=1"]) {
        let Ok(Verified::Message(m)) = verify(&message(t, b""), &key(), &expect()) else {
            panic!("{t}")
        };
        assert_eq!(m.content_type, t);
        assert_eq!(m.config.keys.is_some(), t == COMPACT, "{t}");
        assert!(m.body.is_empty());
    }
}

#[test]
fn a_stream_round_trips_however_it_is_cut() {
    for data in [data(), vec![], vec![1; 64]] {
        let s = stream(PACKED, &data);
        for piece in [1, 7, 1000] {
            assert_eq!(read(&s, &s.body, piece), Ok(data.clone()));
        }
    }
    let s = stream(COMPACT, &data());
    let Ok(Verified::Stream(h)) = verify(&s.header, &key(), &expect()) else {
        panic!("verified")
    };
    assert_eq!(h.content_type, COMPACT);
    assert_eq!(h.config.keys, Some(Keys::Compact));
    assert_eq!((h.chunk, h.kind, h.mode), (32, Kind::Bytes, Mode::Sig));
    let old = encode_stream(&sign, KID, [1; 16], [2; 16], &old_params(COMPACT), &data());
    assert!(s.header.len() + 100 < old.header.len());
}

#[test]
fn p256_signs_both_forms() {
    let rng = SystemRandom::new();
    let alg = &ECDSA_P256_SHA256_FIXED_SIGNING;
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
    let pair = EcdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref()).unwrap();
    let key = Key {
        ed25519: false,
        public: pair.public_key().as_ref().to_vec(),
    };
    let sign = |m: &[u8]| pair.sign(&rng, m).unwrap().as_ref().to_vec();
    let mut p = params(COMPACT);
    p.alg = Alg::Esp256;
    let m = encode_short_message(&sign, KID, NONCE, &p, BODY);
    assert!(verify(&m.body, &key, &expect()).is_ok());
    let s = encode_short_stream(&sign, KID, NONCE, &p, 32, Kind::Bytes, &data());
    assert!(verify(&s.header, &key, &expect()).is_ok());
    // the algorithm is signed: a signer that names the other one is refused
    p.alg = Alg::Ed25519;
    let m = encode_short_message(&sign, KID, NONCE, &p, BODY);
    assert_eq!(
        verify(&m.body, &key, &expect()).unwrap_err(),
        Error::BadSignature
    );
}

#[test]
fn a_request_that_moved_or_changed_does_not_verify() {
    let e = expect;
    let moved = [
        (
            "audience",
            Expect {
                audience: "https://other.example.test",
                ..e()
            },
        ),
        (
            "method",
            Expect {
                method: "PUT",
                ..e()
            },
        ),
        (
            "path",
            Expect {
                path: "/rpc/procedure.deleteThread",
                ..e()
            },
        ),
        (
            "query",
            Expect {
                query: Some("a=2"),
                ..e()
            },
        ),
        ("no query", Expect { query: None, ..e() }),
        (
            "empty query",
            Expect {
                query: Some(""),
                ..e()
            },
        ),
        (
            "contract",
            Expect {
                contract: Some("AAAAAAAAAAA"),
                ..e()
            },
        ),
        (
            "no contract",
            Expect {
                contract: None,
                ..e()
            },
        ),
    ];
    for (what, expect) in &moved {
        for bytes in [message(COMPACT, BODY), stream(COMPACT, &data()).header] {
            assert_eq!(refusal(&bytes, expect), Some(Error::BadSignature), "{what}");
        }
    }
    // neighbours do not run into each other: the query's text is not the contract's
    let swapped = Expect {
        query: e().contract,
        contract: e().query,
        ..e()
    };
    assert_eq!(
        refusal(&message(COMPACT, BODY), &swapped),
        Some(Error::BadSignature)
    );
}

#[test]
fn a_forged_message_does_not_verify() {
    let honest = message(COMPACT, BODY);
    for at in 0..honest.len() {
        for bit in 0..8 {
            let mut forged = honest.clone();
            forged[at] ^= 1 << bit;
            assert!(
                refusal(&forged, &expect()).is_some(),
                "byte {at}, bit {bit}"
            );
        }
    }
    let mut other = key();
    other.public = Ed25519KeyPair::from_seed_unchecked(&[8; 32])
        .unwrap()
        .public_key()
        .as_ref()
        .to_vec();
    assert_eq!(
        verify(&honest, &other, &expect()).unwrap_err(),
        Error::BadSignature
    );
}

#[test]
fn a_forged_stream_does_not_verify() {
    let honest = stream(COMPACT, &data());
    // the head, item 0 included
    for at in 0..honest.header.len() {
        let mut forged = honest.header.clone();
        forged[at] ^= 1;
        assert!(refusal(&forged, &expect()).is_some(), "byte {at}");
    }
    // the body: its copy of the head, and every chunk
    for at in 0..honest.body.len() {
        let mut forged = honest.body.clone();
        forged[at] ^= 1;
        assert!(read(&honest, &forged, 1000).is_err(), "byte {at}");
    }
    // cut before its last chunk
    let cut = &honest.body[..honest.body.len() - 1];
    assert_eq!(read(&honest, cut, 1000), Err(Error::Truncated));
    // the chunks of one stream after the head of another
    let p = params(COMPACT);
    let other = encode_short_stream(&sign, KID, [6; 8], &p, 32, Kind::Bytes, &data());
    let mixed = [&other.header[..], &honest.body[honest.header.len()..]].concat();
    assert_eq!(read(&other, &mixed, 1000), Err(Error::BadSignature));
}

#[test]
fn the_time_and_the_size_are_checked() {
    for (now, want) in [
        (NOW + 60, None),
        (NOW + 61, Some(Error::Expired)),
        (NOW + 60 - 900, None),
        (NOW + 60 - 901, Some(Error::Expired)),
    ] {
        let e = Expect { now, ..expect() };
        assert_eq!(refusal(&message(COMPACT, BODY), &e), want, "{now}");
        assert_eq!(refusal(&stream(COMPACT, BODY).header, &e), want, "{now}");
    }
    let e = Expect {
        max_total: 2,
        ..expect()
    };
    assert_eq!(refusal(&message(COMPACT, BODY), &e), Some(Error::TooLarge));
    assert_eq!(
        refusal(&stream(COMPACT, BODY).header, &e),
        Some(Error::TooLarge)
    );
    let e = Expect {
        media_type: "application/vnd.another.cose+cbor-seq; v=2",
        ..expect()
    };
    assert_eq!(
        refusal(&message(COMPACT, BODY), &e),
        Some(Error::UnsupportedMediaType)
    );
}

#[test]
fn a_well_signed_header_of_another_shape_is_refused() {
    let with = |k: i64, v: Value| {
        let mut c = claims();
        c.retain(|(l, _)| *l != k);
        c.push((k, v));
        refusal(&signed(&protected(c), BODY), &expect())
    };
    assert_eq!(with(-6, int(2)), None, "the honest one");
    for (what, k, v, want) in [
        (
            "a long nonce",
            7,
            Value::Bytes(vec![1; 16]),
            Error::Malformed,
        ),
        ("no nonce", 7, Value::Bytes(vec![]), Error::Malformed),
        ("a text expiry", 4, text("soon"), Error::Malformed),
        ("another claim", -9, text("/rpc"), Error::Malformed),
        (
            "a numbered type as text",
            -6,
            text(COMPACT),
            Error::Malformed,
        ),
        ("an empty type", -6, text(""), Error::Malformed),
        ("a long type", -6, text(&"x".repeat(256)), Error::Malformed),
        (
            "a number of a later version",
            -6,
            int(99),
            Error::UnsupportedMediaType,
        ),
    ] {
        assert_eq!(with(k, v), Some(want), "{what}");
    }
    for missing in [4, 7, -6] {
        let mut c = claims();
        c.retain(|(l, _)| *l != missing);
        assert_eq!(
            refusal(&signed(&protected(c), BODY), &expect()),
            Some(Error::Malformed),
            "without {missing}"
        );
    }
    // an algorithm beside the short claims
    let Value::Map(mut m) = protected(claims()) else {
        panic!()
    };
    m.push((int(1), int(-19)));
    assert_eq!(
        refusal(&signed(&Value::Map(m), BODY), &expect()),
        Some(Error::Malformed)
    );
}

#[test]
fn no_form_stands_for_another() {
    // a message's signature is not a stream header's, over the same bytes
    assert_ne!(USE_MESSAGE, USE_STREAM);
    let m = message(COMPACT, b"");
    let head = [StreamConfig::new(32).encode(), m].concat();
    assert_eq!(refusal(&head, &expect()), Some(Error::BadSignature));
    // a stream's header with a payload
    let m = message(COMPACT, BODY);
    let head = [StreamConfig::new(32).encode(), m].concat();
    assert_eq!(refusal(&head, &expect()), Some(Error::Malformed));
    // a stream's header alone, as a message
    let s = stream(COMPACT, b"");
    let item1 = &s.header[StreamConfig::new(32).encode().len()..];
    assert_eq!(refusal(item1, &expect()), Some(Error::BadSignature));
    // a request signature of the family with a payload attached (claims `6` and `7`, no external data of this form)
    let ticket = protected(vec![(6, int(NOW)), (7, Value::Bytes(NONCE.to_vec()))]);
    assert_eq!(
        refusal(&signed(&ticket, BODY), &expect()),
        Some(Error::Malformed)
    );
}

fn old_params(content_type: &str) -> Params<'_> {
    let c = context();
    Params {
        alg: Alg::Ed25519,
        method: c.method,
        path: c.path,
        content_type,
        exp: NOW + 60,
        config: StreamConfig::new(4096),
    }
}

#[test]
fn the_long_form_still_verifies_and_never_carries_a_packed_body() {
    for (t, want) in [
        (COMPACT, None),
        (PACKED, Some(Error::Malformed)),
        (
            "Application/vnd.cratestack.PACKED; a=1",
            Some(Error::Malformed),
        ),
    ] {
        let m = encode_message(&sign, KID, [1; 16], &old_params(t), BODY);
        assert_eq!(refusal(&m.body, &expect()), want, "{t}");
        let s = encode_stream(&sign, KID, [1; 16], [2; 16], &old_params(t), BODY);
        assert_eq!(refusal(&s.header, &expect()), want, "{t}");
    }
}

#[test]
fn the_header_holds_nothing_the_verifier_knows() {
    let body = message(COMPACT, BODY);
    let Some(Value::Array(a)) = strict(&body) else {
        panic!()
    };
    let Value::Bytes(prot) = &a[0] else { panic!() };
    let p = strict(prot).unwrap();
    assert_eq!(get(get(&p, 15).unwrap(), -6), Some(&int(2)));
    for known in [context().path, context().audience, COMPACT] {
        assert!(!body.windows(known.len()).any(|w| w == known.as_bytes()));
    }
}

fn acting(content_type: &str) -> ShortParams<'_> {
    ShortParams {
        act_as: Some("org_acme-1"),
        ..params(content_type)
    }
}

/// A verifier reads the account from the verified configuration, whatever the form of the body.
#[test]
fn the_account_the_sender_acts_for_is_signed_in_both_forms() {
    let m = encode_short_message(&sign, KID, NONCE, &acting(PACKED), BODY).body;
    let s = encode_short_stream(&sign, KID, NONCE, &acting(PACKED), 32, Kind::Bytes, &data());
    for bytes in [&m, &s.header] {
        let config = match verify(bytes, &key(), &expect()).unwrap() {
            Verified::Message(m) => m.config,
            Verified::Stream(s) => s.config,
        };
        assert_eq!(config.act_as.as_deref(), Some("org_acme-1"));
        // another account of the same length does not verify
        let at = bytes.windows(10).position(|w| w == b"org_acme-1").unwrap();
        let mut other = bytes.clone();
        other[at + 9] = b'2';
        assert_eq!(refusal(&other, &expect()), Some(Error::BadSignature));
    }
    assert_eq!(read(&s, &s.body, 7).unwrap(), data());
    // who acts for nobody sends the same bytes as before
    let Verified::Message(own) = verify(&message(PACKED, BODY), &key(), &expect()).unwrap() else {
        panic!("a message")
    };
    assert_eq!(own.config.act_as, None);
}

#[test]
fn an_account_that_is_no_account_id_is_malformed() {
    let claims = |account: Value| {
        Value::Map(vec![
            (int(4), Value::Bytes(KID.to_vec())),
            (
                int(15),
                Value::Map(vec![
                    (int(4), int(NOW + 60)),
                    (int(7), Value::Bytes(NONCE.to_vec())),
                    (int(-6), int(1)),
                    (int(-11), account),
                ]),
            ),
        ])
    };
    assert_eq!(refusal(&signed(&claims(text("a")), BODY), &expect()), None);
    let long = "a".repeat(65);
    for bad in [text(""), text("a b"), text(&long), int(1), Value::Null] {
        let bytes = signed(&claims(bad.clone()), BODY);
        assert_eq!(
            refusal(&bytes, &expect()),
            Some(Error::Malformed),
            "{bad:?}"
        );
    }
}

const FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../vectors/cose-signatures/short.json"
);

fn vectors() -> J {
    let b = |x: &[u8]| URL_SAFE_NO_PAD.encode(x);
    let c = context();
    let mut cases = Vec::new();
    for (id, t) in [
        ("compact", COMPACT),
        ("packed", PACKED),
        ("text_type", "text/x-own"),
    ] {
        cases.push(
            json!({"id": format!("message_{id}"), "form": "message", "content_type": t,
            "data": b(BODY), "body": b(&message(t, BODY))}),
        );
        let s = stream(t, &data());
        cases.push(
            json!({"id": format!("stream_{id}"), "form": "stream", "content_type": t,
            "data": b(&data()), "stream_header": b(&s.header), "body": b(&s.body)}),
        );
    }
    let m = encode_short_message(&sign, KID, NONCE, &acting(PACKED), BODY);
    cases.push(
        json!({"id": "message_act_as", "form": "message", "content_type": PACKED, "act_as": "org_acme-1",
        "data": b(BODY), "body": b(&m.body)}),
    );
    let s = encode_short_stream(&sign, KID, NONCE, &acting(PACKED), 32, Kind::Bytes, &data());
    cases.push(
        json!({"id": "stream_act_as", "form": "stream", "content_type": PACKED, "act_as": "org_acme-1",
        "data": b(&data()), "stream_header": b(&s.header), "body": b(&s.body)}),
    );
    json!({
        "note": "test-only keys, made up",
        "key": {"alg": "ed25519", "kid": hex::encode(KID), "public": hex::encode(key().public), "seed": hex::encode(SEED)},
        "now": NOW, "exp": NOW + 60, "nonce": hex::encode(NONCE), "chunk": 32, "media_type": MEDIA,
        "request": {"audience": c.audience, "method": c.method, "path": c.path, "query": c.query, "contract": c.contract},
        "cases": cases,
    })
}

#[ignore = "writes the vectors; see the module's comment"]
#[test]
fn write_the_vectors() {
    let s = serde_json::to_string_pretty(&vectors()).unwrap() + "\n";
    std::fs::write(FILE, s).unwrap();
}

#[test]
fn the_vectors_are_current() {
    let file: J = serde_json::from_str(&std::fs::read_to_string(FILE).unwrap()).unwrap();
    assert_eq!(file, vectors());
}
