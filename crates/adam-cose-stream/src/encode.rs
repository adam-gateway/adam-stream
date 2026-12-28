//! The encoder: the bytes a client sends. The caller signs; this crate never holds a private key.

use std::future::Future;

use ciborium::Value;

use crate::cbor::{bytes, encode as cbor, int, text};
use crate::config::{Kind, StreamConfig};
use crate::decode::{Alg, KID_LEN, LABEL_CHAIN_HASH, LABEL_CONFIG_HASH, Mode};
use crate::key::{sha256, to_be_signed};
use crate::media_type::MediaType;
use crate::message::ready;
use crate::short::{SHORT_NONCE_LEN, ShortParams, external_aad, protected};

/// What a stream or a single message says about itself.
pub struct Params<'a> {
    /// The key's algorithm: Ed25519 or ESP256 (P-256). It goes into the protected header and the claims.
    pub alg: Alg,
    /// The request's method.
    pub method: &'a str,
    /// The request's path.
    pub path: &'a str,
    /// The type of the signed bytes, which the service behind receives.
    pub content_type: &'a str,
    /// Expiry, seconds.
    pub exp: i64,
    /// The configuration: chunk size, kind, key encoding and negotiation. The encoder sets its `mode` to the form it
    /// writes.
    pub config: StreamConfig,
}

/// A signed stream, ready to send.
pub struct Encoded {
    /// The head: item 0 (the config) and item 1 (the header item). `Stream-Header` is their base64url.
    pub header: Vec<u8>,
    /// The `Content-Type`.
    pub media_type: String,
    /// The body: the head, then the chunks.
    pub body: Vec<u8>,
}

/// The claims both forms sign: `4` expiry, `7` nonce, `-1` version, `-2` stream id (stream only), `-3` algorithm, `-5` hash,
/// `-6` content type, `-8` method, `-9` path, `-10` role.
pub(crate) fn claims(p: &Params<'_>, nonce: &[u8; 16], sid: Option<&[u8; 16]>) -> Value {
    let mut c = vec![
        (int(4), int(p.exp)),
        (int(7), bytes(nonce)),
        (int(-1), int(1)),
        (int(-3), int(p.alg.cose())),
        (int(-5), int(-16)),
        (int(-6), text(p.content_type)),
        (int(-8), text(p.method)),
        (int(-9), text(p.path)),
        (int(-10), text("req")),
    ];
    if let Some(sid) = sid {
        c.push((int(-2), bytes(sid)));
    }
    Value::Map(c)
}

/// A stream encoder that is pushed data as it comes and holds at most one chunk of it. The stream is always the stream
/// form, `mode=sig`.
///
/// [`StreamEncoder::start`] writes item 0 (the config) and item 1 (the header), [`StreamEncoder::push`] returns the signed
/// chunks that the data completes, and [`StreamEncoder::finish`] returns the final chunk. The body is the head, then every
/// chunk in the order returned. The bytes are those of [`encode_stream_with`] for the same inputs, however the data is
/// split across pushes. A chunk is held back until more data or the end shows whether it is the last one, so a body that is
/// an exact multiple of the chunk size ends with a full final chunk, never an empty one.
///
/// The header holds no length and no digest, so nothing about the data has to be known up front. This crate has no
/// runtime: the futures are the caller's to drive.
pub struct StreamEncoder {
    sid: Vec<u8>,
    chunk: usize,
    header_hash: Vec<u8>,
    prev: Vec<u8>,
    idx: u64,
    sent: u64,
    buf: Vec<u8>,
}

impl StreamEncoder {
    /// Sign the header and start. Returns the encoder and the head's bytes: item 0, the config, then item 1, the header
    /// (`Stream-Header` is their base64url; the body begins with them).
    ///
    /// # Errors
    /// The error `sign` returns.
    ///
    /// # Panics
    /// If the chunk size is zero.
    pub async fn start<S, Fut, E>(
        sign: &mut S,
        kid: [u8; KID_LEN],
        nonce: [u8; 16],
        sid: [u8; 16],
        p: &Params<'_>,
    ) -> Result<(Self, Vec<u8>), E>
    where
        S: FnMut(Vec<u8>) -> Fut,
        Fut: Future<Output = Result<Vec<u8>, E>>,
    {
        let mut config = p.config.clone();
        config.mode = Mode::Sig;
        let chunk = config.chunk;
        assert!(chunk > 0, "a chunk holds at least one byte");
        let item0 = config.encode();
        let prot = cbor(&Value::Map(vec![
            (int(1), int(p.alg.cose())),
            (int(4), bytes(&kid)),
            (int(LABEL_CHAIN_HASH), int(-16)),
            (int(LABEL_CONFIG_HASH), bytes(&sha256(&item0))),
        ]))
        .expect("protected header");
        let payload = cbor(&claims(p, &nonce, Some(&sid))).expect("claims");
        let sig = sign(to_be_signed(&prot, &[], &payload)).await?;
        let item1 = cbor(&Value::Array(vec![
            bytes(&prot),
            Value::Map(Vec::new()),
            bytes(&payload),
            bytes(&sig),
        ]))
        .expect("header item");
        Ok(Self::after(sid.to_vec(), chunk, item0, item1))
    }

    /// [`StreamEncoder::start`] in the short form ([`crate::short`]): item 0 holds the chunk size and the kind, and item 1
    /// signs it with the request. The chunks are signed as in the long form. Send it only to a verifier that reads the
    /// short form: an older one refuses it as malformed.
    ///
    /// # Errors
    /// The error `sign` returns.
    ///
    /// # Panics
    /// If the chunk size is zero.
    pub async fn start_short<S, Fut, E>(
        sign: &mut S,
        kid: [u8; KID_LEN],
        nonce: [u8; SHORT_NONCE_LEN],
        p: &ShortParams<'_>,
        chunk: usize,
        kind: Kind,
    ) -> Result<(Self, Vec<u8>), E>
    where
        S: FnMut(Vec<u8>) -> Fut,
        Fut: Future<Output = Result<Vec<u8>, E>>,
    {
        assert!(chunk > 0, "a chunk holds at least one byte");
        let mut config = StreamConfig::new(chunk);
        config.kind = kind;
        config.act_as = p.account().map(str::to_owned);
        let item0 = config.encode();
        let prot = protected(&kid, &nonce, p.exp, p.content_type, None);
        let aad = external_aad(p.alg.cose(), &p.context, Some(&item0));
        let sig = sign(to_be_signed(&prot, &aad, &[])).await?;
        let item1 = cbor(&Value::Array(vec![
            bytes(&prot),
            Value::Map(Vec::new()),
            bytes(&[]),
            bytes(&sig),
        ]))
        .expect("header item");
        Ok(Self::after(nonce.to_vec(), chunk, item0, item1))
    }

    /// The encoder after its head, and the head.
    fn after(sid: Vec<u8>, chunk: usize, item0: Vec<u8>, item1: Vec<u8>) -> (Self, Vec<u8>) {
        let header_hash = sha256(&item1);
        let mut head = item0;
        head.extend(item1);
        let encoder = Self {
            sid,
            chunk,
            prev: header_hash.clone(),
            header_hash,
            idx: 0,
            sent: 0,
            buf: Vec::new(),
        };
        (encoder, head)
    }

    /// The media type to send as `Content-Type`, the same for both forms.
    #[must_use]
    pub const fn media_type() -> MediaType {
        MediaType
    }
    /// Add data. Returns the complete signed chunk items it finishes, in order: none, one or several. At most one
    /// chunk, the last one so far, stays held.
    ///
    /// # Errors
    /// The error `sign` returns. After it the encoder must be dropped.
    pub async fn push<S, Fut, E>(
        &mut self,
        sign: &mut S,
        mut data: &[u8],
    ) -> Result<Vec<Vec<u8>>, E>
    where
        S: FnMut(Vec<u8>) -> Fut,
        Fut: Future<Output = Result<Vec<u8>, E>>,
    {
        let mut out = Vec::new();
        while !data.is_empty() {
            if self.buf.len() == self.chunk {
                // more data follows, so the held chunk is not the last
                let full = std::mem::take(&mut self.buf);
                out.push(self.seal(sign, &full, false).await?);
            }
            let take = (self.chunk - self.buf.len()).min(data.len());
            self.buf.extend_from_slice(&data[..take]);
            data = &data[take..];
        }
        Ok(out)
    }

    /// End the data. Returns the final chunk item, which also signs the total length.
    ///
    /// # Errors
    /// The error `sign` returns.
    pub async fn finish<S, Fut, E>(mut self, sign: &mut S) -> Result<Vec<u8>, E>
    where
        S: FnMut(Vec<u8>) -> Fut,
        Fut: Future<Output = Result<Vec<u8>, E>>,
    {
        let last = std::mem::take(&mut self.buf);
        self.seal(sign, &last, true).await
    }

    async fn seal<S, Fut, E>(&mut self, sign: &mut S, piece: &[u8], fin: bool) -> Result<Vec<u8>, E>
    where
        S: FnMut(Vec<u8>) -> Fut,
        Fut: Future<Output = Result<Vec<u8>, E>>,
    {
        self.sent += piece.len() as u64;
        let mut pl = self.sid.clone();
        pl.extend(self.idx.to_be_bytes());
        pl.push(u8::from(fin));
        pl.extend(&self.prev);
        pl.extend(sha256(piece));
        if fin {
            pl.extend(self.sent.to_be_bytes());
        }
        let tbs = cbor(&Value::Array(vec![
            text("AnotherStreamChunk/1"),
            bytes(&self.header_hash),
            bytes(&[]),
            bytes(&pl),
        ]))
        .expect("chunk to be signed");
        let csig = sign(tbs).await?;
        self.prev = sha256(&csig);
        let item = cbor(&Value::Array(vec![
            int(i64::try_from(self.idx).unwrap_or(0)),
            Value::Bool(fin),
            bytes(piece),
            bytes(&csig),
        ]))
        .expect("chunk");
        self.idx += 1;
        Ok(item)
    }
}

/// Encode `data` as a stream, with a signer that may wait (a platform keystore, a biometric prompt). `sign` is given the
/// bytes to sign and returns the 64-byte signature of the key `kid` names: Ed25519's `R || S` or P-256's fixed `r || s`. It
/// is called once for the header and once per chunk, in order. This crate has no runtime: the future is the caller's to
/// drive. For a body that is not all in memory, use [`StreamEncoder`], which writes the same bytes. For a body small
/// enough to sign whole, see [`encode_message_with`](crate::encode_message_with).
///
/// # Errors
/// The first error `sign` returns.
///
/// # Panics
/// If the chunk size is zero.
pub async fn encode_stream_with<S, Fut, E>(
    mut sign: S,
    kid: [u8; KID_LEN],
    nonce: [u8; 16],
    sid: [u8; 16],
    p: &Params<'_>,
    data: &[u8],
) -> Result<Encoded, E>
where
    S: FnMut(Vec<u8>) -> Fut,
    Fut: Future<Output = Result<Vec<u8>, E>>,
{
    let (mut enc, header) = StreamEncoder::start(&mut sign, kid, nonce, sid, p).await?;
    let mut body = header.clone();
    for item in enc.push(&mut sign, data).await? {
        body.extend(item);
    }
    body.extend(enc.finish(&mut sign).await?);
    Ok(Encoded {
        header,
        media_type: StreamEncoder::media_type().to_string(),
        body,
    })
}

/// Encode `data` as a stream with a signer that answers at once. The same bytes as [`encode_stream_with`]: this is it,
/// driven to its end.
///
/// # Panics
/// Never in practice: every value is the profile's.
pub fn encode_stream(
    sign: &dyn Fn(&[u8]) -> Vec<u8>,
    kid: [u8; KID_LEN],
    nonce: [u8; 16],
    sid: [u8; 16],
    p: &Params<'_>,
    data: &[u8],
) -> Encoded {
    ready(encode_stream_with(
        |m: Vec<u8>| std::future::ready(Ok(sign(&m))),
        kid,
        nonce,
        sid,
        p,
        data,
    ))
}

/// Encode `data` as a stream in the short form with a signer that answers at once: [`StreamEncoder::start_short`], then the
/// chunks. For a body that is not all in memory, use the encoder.
///
/// # Panics
/// If the chunk size is zero.
pub fn encode_short_stream(
    sign: &dyn Fn(&[u8]) -> Vec<u8>,
    kid: [u8; KID_LEN],
    nonce: [u8; SHORT_NONCE_LEN],
    p: &ShortParams<'_>,
    chunk: usize,
    kind: Kind,
    data: &[u8],
) -> Encoded {
    ready(async {
        let mut sign = |m: Vec<u8>| std::future::ready(Ok::<_, std::convert::Infallible>(sign(&m)));
        let (mut enc, header) =
            StreamEncoder::start_short(&mut sign, kid, nonce, p, chunk, kind).await?;
        let mut body = header.clone();
        for item in enc.push(&mut sign, data).await? {
            body.extend(item);
        }
        body.extend(enc.finish(&mut sign).await?);
        Ok(Encoded {
            header,
            media_type: StreamEncoder::media_type().to_string(),
            body,
        })
    })
}
