# Changelog

## [2.0.0](https://github.com/adam-gateway/adam-stream/compare/adam-request-verify-v1.0.1...adam-request-verify-v2.0.0) (2026-12-30)


### ⚠ BREAKING CHANGES

* **adam-cose-stream:** `Expect` has three new required fields, `audience`, `query` and `contract`; `HeaderItem::alg` and `MessageItem::alg` are options, and `MessageItem::config` is read from the verified message. adam-request-verify: `ReqView` has a new required field, `contract`.

### Features

* **adam-cose-stream:** a short form signs the request without repeating it ([#36](https://github.com/adam-gateway/adam-stream/issues/36)) ([01b6e61](https://github.com/adam-gateway/adam-stream/commit/01b6e617a66b4c665332e64acf78f3d988756186))
* **cose-stream:** the short form names the account the sender acts for ([#40](https://github.com/adam-gateway/adam-stream/issues/40)) ([169369b](https://github.com/adam-gateway/adam-stream/commit/169369b8704a7dc362a5ee650f321ca792c230ad))
* **cose-stream:** the short form names the account the sender acts for ([#41](https://github.com/adam-gateway/adam-stream/issues/41)) ([e8b41c1](https://github.com/adam-gateway/adam-stream/commit/e8b41c18792d128ab956f27b4a3e90eb91b1d839))
* **request-verify:** a prompt's binding may name the account it is signed for (ADR-AG-0014) ([#39](https://github.com/adam-gateway/adam-stream/issues/39)) ([2968d1b](https://github.com/adam-gateway/adam-stream/commit/2968d1b719abdcb1cb13eab09cb298908564626a))

## [1.0.1](https://github.com/vaam-apps/adam-stream/compare/adam-request-verify-v1.0.0...adam-request-verify-v1.0.1) (2026-12-19)


### Documentation

* **adam-request-verify:** say the Redis adapter lives in this crate ([#22](https://github.com/vaam-apps/adam-stream/issues/22)) ([f430b85](https://github.com/vaam-apps/adam-stream/commit/f430b85be1dfeda89e13d7d7c7f2ec9e5806f73f))

## [1.0.0](https://github.com/vaam-apps/adam-stream/compare/adam-request-verify-v0.2.1...adam-request-verify-v1.0.0) (2026-12-14)


### ⚠ BREAKING CHANGES

* **deps:** move signing from ring to aws-lc-rs and ban ring ([#20](https://github.com/vaam-apps/adam-stream/issues/20))

### Features

* **deps:** move signing from ring to aws-lc-rs and ban ring ([#20](https://github.com/vaam-apps/adam-stream/issues/20)) ([133a450](https://github.com/vaam-apps/adam-stream/commit/133a450a6fdba45690c73f40e611088254e92b69))

## [0.2.1](https://github.com/vaam-apps/adam-stream/compare/adam-request-verify-v0.2.0...adam-request-verify-v0.2.1) (2026-12-08)

## [0.2.0](https://github.com/vaam-apps/adam-stream/compare/adam-request-verify-v0.1.0...adam-request-verify-v0.2.0) (2026-12-05)


### Features

* **adam-request-verify:** the Redis store moves here behind a redis feature ([#12](https://github.com/vaam-apps/adam-stream/issues/12)) ([f16ee73](https://github.com/vaam-apps/adam-stream/commit/f16ee7301601b5587bf019b3f5e2d0fd150b7d6b))
* **adam-request-verify:** the request verifier moves beside the codec, with a replay prefix per verifier ([#11](https://github.com/vaam-apps/adam-stream/issues/11)) ([bad3418](https://github.com/vaam-apps/adam-stream/commit/bad341895923e9c046ca1ba0732ce44f4e2ba532))
