# Changelog

## [0.12.5](https://github.com/jgnagy/bullion/compare/bullion/v0.12.4...bullion/v0.12.5) (2026-12-06)


### Features

* right-size and make configurable the CA certificate signing digest ([49fc749](https://github.com/jgnagy/bullion/commit/49fc749e7a347ae0b8ea355eaf413c229ae421df))
* select the CA certificate signing digest from the CA key ([a1ab794](https://github.com/jgnagy/bullion/commit/a1ab79465416e14a02fe300ae1bb3d26e476f330))


### Bug Fixes

* harden CA signing digest selection ([fe559d3](https://github.com/jgnagy/bullion/commit/fe559d35b2ad72eef0d801f137416e300f18ec7d))
* keep the original signing error when the digest-less retry fails ([2c7c259](https://github.com/jgnagy/bullion/commit/2c7c2597f26f4b4e09f86779ef434be245b05a76))

## [0.12.4](https://github.com/jgnagy/bullion/compare/bullion/v0.12.3...bullion/v0.12.4) (2026-12-05)


### Features

* load PQC and Ed25519 CA keys ([ec92c7f](https://github.com/jgnagy/bullion/commit/ec92c7f12f5dd30c64db644d526cd0a5930a7037))
* sign certificates without a digest for digest-less CA keys ([4b9c009](https://github.com/jgnagy/bullion/commit/4b9c0099c0bac5e8606b0f9f76aff62b97cebc78))
* support PQC account JWKs ([14cb988](https://github.com/jgnagy/bullion/commit/14cb9885a6dd2350b1e02d7e5c5230b987988730))
* support PQC account JWKs (ML-DSA/SLH-DSA) for ACME accounts ([4e68f85](https://github.com/jgnagy/bullion/commit/4e68f85a9d58f38519902688472beab40b4e631c))
* support PQC and Ed25519 CA signing keys ([ccf57b0](https://github.com/jgnagy/bullion/commit/ccf57b0b9527c5d8bc6432c7a8944fea812621fc))
* support PQC leaf public keys in ACME CSR validation ([1d8e0a1](https://github.com/jgnagy/bullion/commit/1d8e0a1d913c03cde17ca8a353385be3a1af4e2e))
* validate post-quantum CSR subject keys ([9c4fff1](https://github.com/jgnagy/bullion/commit/9c4fff1d9a3fffc8f2b3abd3d5d777e0aa2579ec))


### Bug Fixes

* **docker:** build on Ruby 4.0.10 to match the runtime image ([e2c5180](https://github.com/jgnagy/bullion/commit/e2c51802290fc7b40df7eccacd41776acfb5e604))
* harden PQC account JWS verification ([7171cd0](https://github.com/jgnagy/bullion/commit/7171cd07e39bb90b872611d892626b1dc66b28f4))
* report unverifiable classical CSRs accurately ([a1b69eb](https://github.com/jgnagy/bullion/commit/a1b69eb283f3a1d6499dec3443db47d6bb94004e))
* return problem responses on all account and certificate routes ([2c8ab40](https://github.com/jgnagy/bullion/commit/2c8ab40f6003f653e6ae14eea73b0d7f85165b3d))

## [0.12.3](https://github.com/jgnagy/bullion/compare/bullion/v0.12.2...bullion/v0.12.3) (2026-12-05)


### Bug Fixes

* run puma directly in the docker entrypoint ([4c5995f](https://github.com/jgnagy/bullion/commit/4c5995fe062b3fd5843faddbe93d030d90833ca2))
* run puma directly in the docker entrypoint ([ff0d043](https://github.com/jgnagy/bullion/commit/ff0d0439a5b7958247ae6724f4345d4baed5908f))

## [0.12.2](https://github.com/jgnagy/bullion/compare/bullion/v0.12.1...bullion/v0.12.2) (2026-12-03)


### Bug Fixes

* address review findings on ACME error responses ([0cd7a03](https://github.com/jgnagy/bullion/commit/0cd7a032f1c7854b49f6aa5965aca1e442b029b8))
* return ACME problem+json errors from the CA service ([bba9382](https://github.com/jgnagy/bullion/commit/bba9382d5f90675d7991446477eddab19e1c869e))
* return ACME problem+json errors from the CA service ([b595460](https://github.com/jgnagy/bullion/commit/b595460b8df8e33f6ac5a2db789fc6f0ba417a87)), closes [#110](https://github.com/jgnagy/bullion/issues/110)

## [0.12.1](https://github.com/jgnagy/bullion/compare/bullion/v0.12.0...bullion/v0.12.1) (2026-11-02)


### Bug Fixes

* accept the full RFC 8555 revocation set, add problem docs (ghostex-d76.1) ([e68c9a1](https://github.com/jgnagy/bullion/commit/e68c9a12f17e0655b2a8d9587fd78550df9cc7ab))
* bound ACME nonce minting and expire stale nonces (ghostex-d76.3) ([3938285](https://github.com/jgnagy/bullion/commit/3938285d6dc9b6c91cbd6d9aff5a9729a3cf0760))
* bump trilogy to 2.13.2 for GHSA-744p-w4gc-m3gh (ghostex-d76.7) ([4b3c657](https://github.com/jgnagy/bullion/commit/4b3c657c9eda1a4348f6f1d6aeeb4327269c80ba))
* emit full-width EC JWK coordinates; 400 on malformed EC points (ghostex-d76.4) ([2e98fed](https://github.com/jgnagy/bullion/commit/2e98fed5a227a77548426d797a444c207f0ae58c))
* emit full-width EC JWK coordinates; return 400 malformed on invalid EC points (ghostex-d76.4) ([b23dfd1](https://github.com/jgnagy/bullion/commit/b23dfd1a7219ed6fc7137369ed4370ad57d42223))
* enforce account ownership across ACME by-ID resources (ghostex-d76.1) ([0dfd9b2](https://github.com/jgnagy/bullion/commit/0dfd9b2f74567a051b55c767f6681c4b441eba57))
* enforce authorization and order expiration (ghostex-d76.6) ([c909fc9](https://github.com/jgnagy/bullion/commit/c909fc96d5f97856bd1e2117dcd7bd1b993eee9a))
* fail closed when CA_SECRET is unset outside development/test (ghostex-d76.2) ([f203327](https://github.com/jgnagy/bullion/commit/f2033274f83f7e2de43c20accea0259694cf39f1))
* mint 64-bit certificate serials (ghostex-d76.3) ([db594c6](https://github.com/jgnagy/bullion/commit/db594c6075b42e6521f827094a9c28ad4015c44d))
* sanitize unhandled errors for ACME clients (ghostex-d76.3) ([c382457](https://github.com/jgnagy/bullion/commit/c3824577186dcbc7f9e4eb0572571659df288ecd))

## [0.12.0](https://github.com/jgnagy/bullion/compare/bullion/v0.11.6...bullion/v0.12.0) (2026-10-24)


### ⚠ BREAKING CHANGES

* migrate to Ruby 4.0.9

### Features

* migrate to Ruby 4.0.9 ([6563da6](https://github.com/jgnagy/bullion/commit/6563da60185e30d10f70803ea27b7d2c0c61495f))

## [0.11.6](https://github.com/jgnagy/bullion/compare/bullion/v0.11.5...bullion/v0.11.6) (2026-10-02)


### Bug Fixes

* give each request fiber its own database connection ([c47a277](https://github.com/jgnagy/bullion/commit/c47a2779ab6b115bbb0c9af75559c17010353962))
* give each request fiber its own database connection ([cca3b31](https://github.com/jgnagy/bullion/commit/cca3b313a6adf04ef9680698ca64f53027b58d3b))
* return orderNotReady instead of badCSR for non-ready finalize ([2d5fc6f](https://github.com/jgnagy/bullion/commit/2d5fc6f15f98ba39253b294868674073d56e5f81))

## [0.11.5](https://github.com/jgnagy/bullion/compare/bullion/v0.11.4...bullion/v0.11.5) (2026-09-21)


### Bug Fixes

* **ci:** disable gem attestations to unblock release ([d850693](https://github.com/jgnagy/bullion/commit/d850693bc3ca6c58b15471cea773f0c58df1b0b1))
* **ci:** disable gem attestations to unblock release ([5bd3675](https://github.com/jgnagy/bullion/commit/5bd367593fc1bc4af1c71f27d2ed4bedbff2ad5c))

## [0.11.4](https://github.com/jgnagy/bullion/compare/bullion/v0.11.3...bullion/v0.11.4) (2026-09-21)


### Bug Fixes

* package gem files without relying on git metadata ([ef70f0a](https://github.com/jgnagy/bullion/commit/ef70f0a42285aab8ae8bde1f8f0063e6a0ad38cb))
* package gem files without relying on git metadata ([8515841](https://github.com/jgnagy/bullion/commit/851584156440fef014503a9b3320049554a9083e))

## [0.11.3](https://github.com/jgnagy/bullion/compare/bullion/v0.11.2...bullion/v0.11.3) (2026-07-16)


### Features

* implement revokeCert endpoint (closes [#1](https://github.com/jgnagy/bullion/issues/1)) ([#107](https://github.com/jgnagy/bullion/issues/107)) ([b08c65a](https://github.com/jgnagy/bullion/commit/b08c65a7cbb62abef34d7a24fe7f89124fae4743))


### Bug Fixes

* replace undefined CERT_VALIDITY_DURATION constant with config call ([f858418](https://github.com/jgnagy/bullion/commit/f85841818f6d3511e436c010af86715433c57922))
* replace undefined CERT_VALIDITY_DURATION constant with config call ([8dc0ed0](https://github.com/jgnagy/bullion/commit/8dc0ed0dabdca4d50f720e22ce7d6825233042bb)), closes [#101](https://github.com/jgnagy/bullion/issues/101)

## [0.11.2](https://github.com/jgnagy/bullion/compare/bullion/v0.11.1...bullion/v0.11.2) (2026-02-16)


### Features

* add EdDSA (Ed25519) JWT signature support ([bba2985](https://github.com/jgnagy/bullion/commit/bba29851e1c5644152f4a3e82d82c6c1d5c5ce5e))
* add EdDSA (Ed25519) JWT signature support ([77a2f5b](https://github.com/jgnagy/bullion/commit/77a2f5bfc30db3527ad3fe75136b210956279957)), closes [#3](https://github.com/jgnagy/bullion/issues/3)
* Add test coverage for Ed25519 certificate signing ([59f0f74](https://github.com/jgnagy/bullion/commit/59f0f74a039292a5d804c8e49a880f20ab5d0c1b))


### Bug Fixes

* return proper badPublicKey error for Ed448 ([a21414f](https://github.com/jgnagy/bullion/commit/a21414f66075d47e2b5613d2034fa806a0a78602))

## [0.11.1](https://github.com/jgnagy/bullion/compare/bullion/v0.11.0...bullion/v0.11.1) (2025-08-24)


### Features

* add support for ECDSA CAs ([49b752e](https://github.com/jgnagy/bullion/commit/49b752ef6fde2b0543b59fb1c5977073f21b6731))


### Bug Fixes

* improve detection of SANS for cert-manager ([605f80d](https://github.com/jgnagy/bullion/commit/605f80d97135727ab9a962d6c3078b2b4a74b533))
* loading required bigdecimal gem ([98d1668](https://github.com/jgnagy/bullion/commit/98d1668da600bba890dd0eb035af4a363fa79eef))

## [0.11.0](https://github.com/jgnagy/bullion/compare/bullion/v0.10.3...bullion/v0.11.0) (2025-08-23)


### ⚠ BREAKING CHANGES

* **db:** switch to Trilogy, update db indexes

### Features

* **db:** switch to Trilogy, update db indexes ([42b90b5](https://github.com/jgnagy/bullion/commit/42b90b5977cd497b46654ecf17085715fa6db080))

## [0.10.3](https://github.com/jgnagy/bullion/compare/bullion/v0.10.2...bullion/v0.10.3) (2025-08-23)


### Bug Fixes

* making nonroot user numeric ([b286249](https://github.com/jgnagy/bullion/commit/b28624969b440d0d7fbc87ebef87a00862295183))

## [0.10.2](https://github.com/jgnagy/bullion/compare/bullion/v0.10.1...bullion/v0.10.2) (2025-08-20)


### Bug Fixes

* correct x509 certificate version to ensure x509v3 compliance ([0e8f6d7](https://github.com/jgnagy/bullion/commit/0e8f6d7bb6fc9b6913cff84390b1a5c436b53d2c))

## [0.10.1](https://github.com/jgnagy/bullion/compare/bullion/v0.10.0...bullion/v0.10.1) (2025-07-06)


### Features

* enable automatic Docker image builds ([6854692](https://github.com/jgnagy/bullion/commit/685469269d1f7e5b11c3c87bcd814225d5a26d1e))

## [0.10.0](https://github.com/jgnagy/bullion/compare/bullion/v0.9.0...bullion/v0.10.0) (2025-07-05)


### ⚠ BREAKING CHANGES

* update Docker image with Itsi configuration

### Bug Fixes

* update Docker image with Itsi configuration ([4be39dd](https://github.com/jgnagy/bullion/commit/4be39dd6200f058907029e23a07f19241705b701))

## [0.9.0](https://github.com/jgnagy/bullion/compare/bullion/v0.8.0...bullion/v0.9.0) (2025-07-05)


### ⚠ BREAKING CHANGES

* full ruby and dependency upgrade

### Miscellaneous Chores

* full ruby and dependency upgrade ([7625208](https://github.com/jgnagy/bullion/commit/7625208b1c4fa6b1acb5a0c9e7362001d66e4e08))

## [0.8.0](https://github.com/jgnagy/bullion/compare/bullion-v0.7.3...bullion/v0.8.0) (2025-03-13)


### ⚠ BREAKING CHANGES

* **deps:** require ruby 3.3+

### Miscellaneous Chores

* **deps:** require ruby 3.3+ ([2cbbf69](https://github.com/jgnagy/bullion/commit/2cbbf69b0cdb024ea800d88cfc683437cdc9e5da))
