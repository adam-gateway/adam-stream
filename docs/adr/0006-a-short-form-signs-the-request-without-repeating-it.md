---
status: accepted
date: 2026-12-27
decision-makers: the owner
---

# A short form signs the request without repeating it

This ADR is numbered in this repository. It adds a form beside those of ADR-0001 and changes neither. The owner asked for
the shortest wire on 2026-12-27.

## Context and problem statement

A signed single message adds about 226 bytes to its body. Half of them repeat what the verifier knows: the method, the
path, the algorithm, the type of the body as text and the labels of the profile.

The long form also leaves things out of the signature: the audience, the query, and the `Cratestack-Contract` header. A
packed body (`application/vnd.cratestack.packed`) is read by that header, so an unsigned one could change its meaning.

## Decision outcome

Chosen: a **short form**. The media type stays `application/vnd.another.cose+cbor-seq; v=1`.

1. **Protected header**: `{4: kid, 15: {4: exp, 7: nonce, -6: type}}`, exactly these labels. The nonce has 8 bytes. The type
   is a number of the table below, or text for a type with no number. A numbered type sent as text is malformed.
2. **External data** (`external_aad`): the deterministic CBOR array
   `[1, use, alg, audience, method, path, query or null, contract or null]`. `alg` comes from the key. `contract` is the value
   of the `Cratestack-Contract` header.
3. **`use`** is 9 for a single message and 10 for a stream. Uses 1 to 8 belong to other signatures of the family.
4. **A single message** is `[protected, {}, body, signature]`.
5. **A stream** keeps item 0, with the chunk size and the kind, and its chunks. Item 1 has an empty payload, and its external
   data ends with a ninth item: item 0's exact bytes. The nonce is the stream id. `Stream-Header` is as before.
6. **Telling the forms apart**: the protected labels are exactly `{4, 15}` in the short form.
7. **A packed body travels only in the short form.** A verifier refuses it in the long form as malformed.
8. **Dictionaries and accepted encodings** have no place in a short message. A sender that needs them uses the long form.
9. **`act_as`** (ADR-0005) is a fourth claim of a single message, `-11`, only when the sender acts for an account. A stream
   keeps it in item 0, and one that has the claim is malformed. *Amended 2026-12-28:* the short form had no place for it, but
   a packed body travels in no other form. A verifier from before refuses the fourth claim as malformed.

| Number | Type |
|---|---|
| 1 | `application/cbor` |
| 2 | `application/vnd.cratestack.compact+cbor` |
| 3 | `application/vnd.cratestack.packed` |
| 4 | `application/cbor-seq` |
| 5 | `application/vnd.cratestack.compact+cbor-seq` |
| 6 | `application/json` |
| 7 | `application/octet-stream` |

```mermaid
sequenceDiagram
    participant C as Client
    participant V as Verifier
    C->>C: external data from the request, then sign
    C->>V: request with [protected, {}, body, signature]
    V->>V: find the key by kid
    V->>V: rebuild the external data from the request received
    alt signature, expiry or nonce fails
        V-->>C: refused
    else all pass
        V->>V: hand on the body with its type
    end
```

```mermaid
stateDiagram-v2
    [*] --> Parsed: labels are 4 and 15
    [*] --> LongForm: labels of ADR-0001
    Parsed --> Verified: signature fits the request
    Parsed --> Refused: request moved or changed
    Verified --> Accepted: expiry fits, type known
    Verified --> Refused: expired, or an unknown type (415)
    LongForm --> Refused: packed body
```

### Consequences

* Good: a single message adds 102 bytes instead of 226. A stream saves more, because its head travels twice.
* Good: a request cannot move to another audience, path or query, and its contract header cannot change.
* Good: the long form is untouched, so its vectors and clients stay valid.
* Bad: a wrong method or path is now `BadSignature`, not `Malformed`, because the verifier sees only that the signature fails.
* Bad: a verifier without this change refuses the short form as malformed. Upgrade every verifier first, then the senders.
* Bad: `Expect` has three new required fields. A verifier must say its audience, the query and the contract.
* An 8-byte nonce is what `Request-Signature` uses. A repeat within one key's 15 minutes only refuses a request.

The crate's feature `verify` is on by default. A client in a browser builds with `default-features = false` and `sha2`,
because aws-lc-rs does not build for `wasm32-unknown-unknown`.

### Confirmation

`crates/adam-cose-stream/tests/short.rs` and `the_short_form_makes_the_same_checks` in
`crates/adam-request-verify/tests/signed_body.rs`. Vectors: `vectors/cose-signatures/short.json`.
