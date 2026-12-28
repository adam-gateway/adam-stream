//! What a prompt's binding may hold: the five items of ADR-0034, and the account it is signed for (ADR-AG-0014).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use adam_request_verify::cbor::{encode, text};
use adam_request_verify::cose::Binding;
use adam_request_verify::error::Reason;
use ciborium::Value;

const ACCOUNT: &str = "0b8c5c6e-7e0c-4d0a-9d2e-2f7a3b1c4d5e";

fn bound(extra: &[Value]) -> Vec<u8> {
    let mut items = vec![
        text("chat"),
        Value::Bytes(vec![1; 32]),
        text("m1"),
        Value::Bytes(vec![2; 32]),
        text("t1"),
    ];
    items.extend_from_slice(extra);
    encode(&Value::Array(items)).expect("cbor")
}

#[test]
fn a_binding_may_name_the_account_it_is_signed_for() {
    let five = Binding::parse(&bound(&[])).expect("five items");
    assert_eq!(five.account, None);
    let six = Binding::parse(&bound(&[text(ACCOUNT)])).expect("six items");
    assert_eq!(six.account.as_deref(), Some(ACCOUNT));
    assert_eq!((six.thread, six.msg), (five.thread, five.msg));
}

#[test]
fn anything_else_after_the_thread_is_refused() {
    let long = "a".repeat(65);
    for extra in [
        vec![text("")],
        vec![text("a b")],
        vec![text("a:b")],
        vec![text(&long)],
        vec![Value::Null],
        vec![Value::Bytes(vec![1])],
        vec![text("a"), text("b")],
    ] {
        assert_eq!(
            Binding::parse(&bound(&extra)),
            Err(Reason::Malformed),
            "{extra:?}"
        );
    }
}

#[test]
fn the_signer_writes_what_the_reader_reads() {
    use adam_request_verify::sign::{prompt_binding, prompt_binding_for};
    let (content, props) = ([1; 32], [2; 32]);
    assert_eq!(
        prompt_binding("chat", &content, "m1", &props, "t1"),
        bound(&[])
    );
    assert_eq!(
        prompt_binding_for(ACCOUNT, "chat", &content, "m1", &props, "t1"),
        bound(&[text(ACCOUNT)])
    );
}
