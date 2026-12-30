# Changelog

## [2.0.0](https://github.com/adam-gateway/adam-stream/compare/adam-leaf-v1.0.0...adam-leaf-v2.0.0) (2026-12-30)


### ⚠ BREAKING CHANGES

* **adam-cose-stream:** `Expect` has three new required fields, `audience`, `query` and `contract`; `HeaderItem::alg` and `MessageItem::alg` are options, and `MessageItem::config` is read from the verified message. adam-request-verify: `ReqView` has a new required field, `contract`.

### Features

* **adam-cose-stream:** a short form signs the request without repeating it ([#36](https://github.com/adam-gateway/adam-stream/issues/36)) ([01b6e61](https://github.com/adam-gateway/adam-stream/commit/01b6e617a66b4c665332e64acf78f3d988756186))

## [1.0.0](https://github.com/vaam-apps/adam-stream/compare/adam-leaf-v0.2.1...adam-leaf-v1.0.0) (2026-12-14)


### ⚠ BREAKING CHANGES

* **deps:** move signing from ring to aws-lc-rs and ban ring ([#20](https://github.com/vaam-apps/adam-stream/issues/20))

### Features

* **deps:** move signing from ring to aws-lc-rs and ban ring ([#20](https://github.com/vaam-apps/adam-stream/issues/20)) ([133a450](https://github.com/vaam-apps/adam-stream/commit/133a450a6fdba45690c73f40e611088254e92b69))

## [0.2.1](https://github.com/vaam-apps/adam-stream/compare/adam-leaf-v0.2.0...adam-leaf-v0.2.1) (2026-12-08)

## [0.2.0](https://github.com/vaam-apps/adam-stream/compare/adam-leaf-v0.1.0...adam-leaf-v0.2.0) (2026-12-05)


### Features

* **adam-leaf:** the leaf/v1 contract and a workload signer with its key in memory ([#10](https://github.com/vaam-apps/adam-stream/issues/10)) ([4327915](https://github.com/vaam-apps/adam-stream/commit/4327915721374dfc439d41c64ecb6f976fff803c))
