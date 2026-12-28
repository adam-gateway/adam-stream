//! The short form of a signed request (ADR-0006 of this repository): what both ends already know is signed and not sent.
//!
//! The body has the same two shapes as before, a single message or a stream, and the same media type. What changes is the
//! `COSE_Sign1` at its front. Its protected header is `{4: kid, 15: {4: exp, 7: nonce, -6: type}}`:
//!
//! - no algorithm: the key's type gives it, and the external data below signs it;
//! - an 8-byte nonce, as a `Request-Signature` has;
//! - the type of the signed bytes as a number ([`TYPES`]), or as text for a type with no number.
//!
//! A single message whose sender acts for an account has a fourth claim, `-11: act_as` (ADR-0005). A stream has it in item 0,
//! like the long form. The verified configuration names it either way.
//!
//! The **external data** (`external_aad` of RFC 9052) is the deterministic CBOR array
//! `[1, use, alg, audience, method, path, query or null, contract or null]`, and for a stream item 0's exact bytes as a ninth
//! item. `use` is [`USE_MESSAGE`] or [`USE_STREAM`], which no other signature of the family has, so none can stand for
//! another. The verifier builds it from the request it received: a request moved to another audience, method, path or query,
//! or one whose contract header changed, does not verify.
//!
//! A receiver tells the forms apart by the labels of the protected header: `{4, 15}` is this form.

use ciborium::Value;

use crate::cbor::{as_int, bytes, encode, get, int, text};
use crate::config::{Keys, is_account_id};
use crate::decode::{Alg, KID_LEN};
use crate::error::Error;

/// The external data's `use` of a short single message.
pub const USE_MESSAGE: i64 = 9;
/// The external data's `use` of a short stream's header.
pub const USE_STREAM: i64 = 10;
/// The length of a short form's nonce, bytes.
pub const SHORT_NONCE_LEN: usize = 8;
/// The protected-header label of the claims (RFC 9597).
pub(crate) const LABEL_CLAIMS: i64 = 15;
/// The claim of a single message that names the account the sender acts for.
const CLAIM_ACT_AS: i64 = -11;
/// The longest type sent as text, bytes.
const MAX_TYPE: usize = 255;

/// CrateStack's packed bodies. They are read with the shape the `Cratestack-Contract` header names, so only a form that
/// signs that header may carry one.
pub const PACKED: &str = "application/vnd.cratestack.packed";

/// The types with a number. A number is never given to another type.
pub const TYPES: [(i64, &str); 7] = [
    (1, "application/cbor"),
    (2, "application/vnd.cratestack.compact+cbor"),
    (3, PACKED),
    (4, "application/cbor-seq"),
    (5, "application/vnd.cratestack.compact+cbor-seq"),
    (6, "application/json"),
    (7, "application/octet-stream"),
];

/// What the request around the body says, which the short form signs and does not send.
#[derive(Clone, Copy, Debug)]
pub struct Context<'a> {
    /// The audience the verifier checks for.
    pub audience: &'a str,
    /// The method.
    pub method: &'a str,
    /// The path, as the verifier receives it.
    pub path: &'a str,
    /// The query without the `?`, as the verifier receives it.
    pub query: Option<&'a str>,
    /// The value of the `Cratestack-Contract` header, when the request has it.
    pub contract: Option<&'a str>,
}

/// What a short form says about itself. See [`crate::encode_short_message_with`].
#[derive(Clone, Copy, Debug)]
pub struct ShortParams<'a> {
    /// The key's algorithm.
    pub alg: Alg,
    /// The request.
    pub context: Context<'a>,
    /// The type of the signed bytes, which the service behind receives.
    pub content_type: &'a str,
    /// Expiry, seconds.
    pub exp: i64,
    /// The account the sender acts for ([`is_account_id`]); `None`: the sender acts for itself.
    pub act_as: Option<&'a str>,
}

impl<'a> ShortParams<'a> {
    /// The account, which must be an account id.
    ///
    /// # Panics
    /// When it is not: a verifier would refuse the request.
    pub(crate) fn account(&self) -> Option<&'a str> {
        assert!(self.act_as.is_none_or(is_account_id), "an account id");
        self.act_as
    }
}

/// Whether `content_type` is [`PACKED`], in any case and with any parameters.
pub(crate) fn is_packed(content_type: &str) -> bool {
    content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .eq_ignore_ascii_case(PACKED)
}

/// The external data of a message, or of a stream whose item 0 is `item0`.
pub(crate) fn external_aad(alg: i64, c: &Context<'_>, item0: Option<&[u8]>) -> Vec<u8> {
    let mut a = vec![
        int(1),
        int(if item0.is_some() {
            USE_STREAM
        } else {
            USE_MESSAGE
        }),
        int(alg),
        text(c.audience),
        text(c.method),
        text(c.path),
        c.query.map_or(Value::Null, text),
        c.contract.map_or(Value::Null, text),
    ];
    a.extend(item0.map(bytes));
    encode(&Value::Array(a)).expect("external data")
}

/// The protected header.
pub(crate) fn protected(
    kid: &[u8; KID_LEN],
    nonce: &[u8; SHORT_NONCE_LEN],
    exp: i64,
    content_type: &str,
    act_as: Option<&str>,
) -> Vec<u8> {
    let kind = TYPES
        .iter()
        .find(|(_, t)| *t == content_type)
        .map_or_else(|| text(content_type), |(n, _)| int(*n));
    let mut claims = vec![(int(4), int(exp)), (int(7), bytes(nonce)), (int(-6), kind)];
    claims.extend(act_as.map(|account| (int(CLAIM_ACT_AS), text(account))));
    encode(&Value::Map(vec![
        (int(4), bytes(kid)),
        (int(LABEL_CLAIMS), Value::Map(claims)),
    ]))
    .expect("protected header")
}

/// The claims of a short form.
#[derive(Clone, Debug)]
pub(crate) struct ShortClaims {
    pub exp: i64,
    pub nonce: Vec<u8>,
    pub content_type: ShortType,
    pub act_as: Option<String>,
}

/// The type a short form names.
#[derive(Clone, Debug)]
pub(crate) enum ShortType {
    Known(String),
    /// A number this version does not know: a newer sender's.
    Unknown,
}

impl ShortClaims {
    /// Structure only: exactly the labels `4`, `7`, `-6` and, for an account, `-11`, a nonce of its length, and a type in its one spelling.
    pub(crate) fn parse(v: &Value) -> Result<Self, Error> {
        let Value::Map(entries) = v else {
            return Err(Error::Malformed);
        };
        let (Some(exp), Some(Value::Bytes(nonce)), Some(kind)) =
            (get(v, 4).and_then(as_int), get(v, 7), get(v, -6))
        else {
            return Err(Error::Malformed);
        };
        let act_as = match get(v, CLAIM_ACT_AS) {
            None => None,
            Some(Value::Text(account)) if is_account_id(account) => Some(account.clone()),
            Some(_) => return Err(Error::Malformed),
        };
        if entries.len() != 3 + usize::from(act_as.is_some()) || nonce.len() != SHORT_NONCE_LEN {
            return Err(Error::Malformed);
        }
        let content_type = match kind {
            Value::Text(t)
                if (1..=MAX_TYPE).contains(&t.len()) && !TYPES.iter().any(|(_, k)| k == t) =>
            {
                ShortType::Known(t.clone())
            }
            Value::Integer(_) => as_int(kind)
                .and_then(|n| TYPES.iter().find(|(k, _)| *k == n))
                .map_or(ShortType::Unknown, |(_, t)| {
                    ShortType::Known((*t).to_owned())
                }),
            _ => return Err(Error::Malformed),
        };
        Ok(Self {
            exp,
            nonce: nonce.clone(),
            content_type,
            act_as,
        })
    }

    /// The claims against the time, once the signature has verified. Returns the type and the key encoding it implies.
    #[cfg(feature = "verify")]
    pub(crate) fn check(
        &self,
        expect: &crate::decode::Expect<'_>,
    ) -> Result<(String, Option<Keys>), Error> {
        crate::decode::check_exp(self.exp, expect)?;
        match &self.content_type {
            ShortType::Known(t) => Ok((t.clone(), Keys::from_inner_content_type(t))),
            ShortType::Unknown => Err(Error::UnsupportedMediaType),
        }
    }
}
