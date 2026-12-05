# Changelog

## [0.8.0](https://github.com/payam-foundation/dotvpn-wire/compare/v0.7.0...v0.8.0) (2026-12-05)


### Features

* **transport:** SpliceIdle, Splice with an opt-in idle timeout ([#43](https://github.com/payam-foundation/dotvpn-wire/issues/43)) ([8c7d3c4](https://github.com/payam-foundation/dotvpn-wire/commit/8c7d3c441b33640eac3ec0a2ebcdf522b32e126a))

## [0.7.0](https://github.com/payam-foundation/dotvpn-wire/compare/v0.6.0...v0.7.0) (2026-12-04)


### ⚠ BREAKING CHANGES

* **gate,probe:** removed gate.NodeState, probe.Run, probe.Result and probe.SubjectPrefix. Also adds shared carrier dialers, shaped streams, capacity gate and signed client version policy.

### Code Refactoring

* **gate,probe:** drop control-plane-only API ([5bdc47b](https://github.com/payam-foundation/dotvpn-wire/commit/5bdc47bf4c74f3fe8b7b04d261de92c18b62ad23))

## [0.6.0](https://github.com/payam-foundation/dotvpn-wire/compare/v0.5.0...v0.6.0) (2026-11-14)


### Features

* **frame:** quantize record sizes to fixed buckets ([#28](https://github.com/payam-foundation/dotvpn-wire/issues/28)) ([8fe9ebf](https://github.com/payam-foundation/dotvpn-wire/commit/8fe9ebfe9ec616c2271163e5da506c6139de0bf6))
* **reverse:** implement elastic pool sizing and burst refill ([#27](https://github.com/payam-foundation/dotvpn-wire/issues/27)) ([9e4462e](https://github.com/payam-foundation/dotvpn-wire/commit/9e4462ecd2a391e6c81c3e701c75e6a6dffba44f))

## [0.5.0](https://github.com/payam-foundation/dotvpn-wire/compare/v0.4.0...v0.5.0) (2026-11-13)


### Features

* **discovery,invite:** dual-blob fleet discovery, relay invite scheme, mirror policy ([#23](https://github.com/payam-foundation/dotvpn-wire/issues/23)) ([ead3a80](https://github.com/payam-foundation/dotvpn-wire/commit/ead3a8032820b8296eb5b04d2b52d74a7f15d2a3))


### Bug Fixes

* **transport:** share one keepalive profile across h2, h3, smux and reverse ([#22](https://github.com/payam-foundation/dotvpn-wire/issues/22)) ([f97f506](https://github.com/payam-foundation/dotvpn-wire/commit/f97f506c8ec6f4e4062f712460f7b1d013b8fe1d))

## [0.4.0](https://github.com/payam-foundation/dotvpn-wire/compare/v0.3.1...v0.4.0) (2026-11-11)


### Features

* **discovery,invite,transport:** device seats, paste chrome, status body ([#18](https://github.com/payam-foundation/dotvpn-wire/issues/18)) ([138e906](https://github.com/payam-foundation/dotvpn-wire/commit/138e9061f0e92691039e5042942aead95268cdf7))

## [0.3.1](https://github.com/payam-foundation/dotvpn-wire/compare/v0.3.0...v0.3.1) (2026-11-10)


### Bug Fixes

* **auth,invite:** accept hard-wrapped secret pastes ([#16](https://github.com/payam-foundation/dotvpn-wire/issues/16)) ([3cfeb3e](https://github.com/payam-foundation/dotvpn-wire/commit/3cfeb3e96fbe2009a6106bed5729da78c9aade0c))

## [0.3.0](https://github.com/payam-foundation/dotvpn-wire/compare/v0.2.1...v0.3.0) (2026-11-09)


### Features

* **discovery:** send opted-in Relays on token refresh ([#14](https://github.com/payam-foundation/dotvpn-wire/issues/14)) ([9cc2255](https://github.com/payam-foundation/dotvpn-wire/commit/9cc22556fed936d712d02aa24ee53444d283be60))

## [0.2.1](https://github.com/payam-foundation/dotvpn-wire/compare/v0.2.0...v0.2.1) (2026-11-07)


### Bug Fixes

* **deps:** bump brotli and klauspost/compress for govulncheck ([#12](https://github.com/payam-foundation/dotvpn-wire/issues/12)) ([6c2e28d](https://github.com/payam-foundation/dotvpn-wire/commit/6c2e28d59093e73e19c906d51e81410f7dead455))
