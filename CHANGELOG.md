# Changelog

## [0.16.0](https://github.com/mileszim/seekrit/compare/sdk-js-v0.15.0...sdk-js-v0.16.0) (2026-12-16)


### Features

* **sdk-js:** @seekrit/sdk/hono — middleware and placeholder proxy for Hono ([#815](https://github.com/mileszim/seekrit/issues/815)) ([c2889e0](https://github.com/mileszim/seekrit/commit/c2889e0ec0a94a064725e06b3fd914452f03a57c))


### Bug Fixes

* **sdk-js:** redact credentials the upstream echoes back ([#827](https://github.com/mileszim/seekrit/issues/827)) ([41c6801](https://github.com/mileszim/seekrit/commit/41c68017ecbd07fb82dc84cf88d4edd653fa552c))

## [0.15.0](https://github.com/mileszim/seekrit/compare/sdk-js-v0.14.0...sdk-js-v0.15.0) (2026-12-14)


### ⚠ BREAKING CHANGES

* the JS SDK requires Node 22+, the Ruby SDK Ruby 3.3+, the Python SDK Python 3.11+, and the Elixir SDK OTP 27+.

### Continuous Integration

* fix recurring workflow failures; drop end-of-life SDK runtimes ([#811](https://github.com/mileszim/seekrit/issues/811)) ([084914f](https://github.com/mileszim/seekrit/commit/084914f8a6cb6a66ec52854a50da54800318ac78))

## [0.14.0](https://github.com/mileszim/seekrit/compare/sdk-js-v0.13.0...sdk-js-v0.14.0) (2026-12-06)


### Features

* **vault:** upgrade executor wrapping keys to ML-KEM-1024 ([#727](https://github.com/mileszim/seekrit/issues/727)) ([9687b14](https://github.com/mileszim/seekrit/commit/9687b14401e053d35fe62b093b3d0c1631a6f143))

## [0.13.0](https://github.com/mileszim/seekrit/compare/sdk-js-v0.12.0...sdk-js-v0.13.0) (2026-12-05)


### Features

* **clients:** resolve ML-KEM-1024 with existing workload credentials ([#710](https://github.com/mileszim/seekrit/issues/710)) ([9f677cb](https://github.com/mileszim/seekrit/commit/9f677cb2bb737c001150ef0192f1a3c98a9e21c5))

## [0.12.0](https://github.com/mileszim/seekrit/compare/sdk-js-v0.11.0...sdk-js-v0.12.0) (2026-11-12)


### Features

* **sdk-js:** @seekrit/sdk/cloudflare-sandbox — seekritEgress as a Container's outbound handler ([#592](https://github.com/mileszim/seekrit/issues/592)) ([3cbe1a8](https://github.com/mileszim/seekrit/commit/3cbe1a86d6f2044ab21dcceb0d280452aa25c4c4))
* substitute placeholders inside Authorization: Basic credentials ([#593](https://github.com/mileszim/seekrit/issues/593)) ([b0cf4b6](https://github.com/mileszim/seekrit/commit/b0cf4b66dc23d365667a591664c5307088a1954a))

## [0.11.0](https://github.com/mileszim/seekrit/compare/sdk-js-v0.10.0...sdk-js-v0.11.0) (2026-11-11)


### Features

* **site:** one category sentence across site, llms.txt and package descriptions ([#580](https://github.com/mileszim/seekrit/issues/580)) ([7a3eb05](https://github.com/mileszim/seekrit/commit/7a3eb055806625b225f3f86491b54969a8c9fdda))

## [0.10.0](https://github.com/mileszim/seekrit/compare/sdk-js-v0.9.0...sdk-js-v0.10.0) (2026-11-08)


### ⚠ BREAKING CHANGES

* **sdk:** enforce rule ports in the JS and Python SDKs ([#562](https://github.com/mileszim/seekrit/issues/562))

### Features

* let agent policy rules name ports from the dashboard and CLI ([#561](https://github.com/mileszim/seekrit/issues/561)) ([42374f1](https://github.com/mileszim/seekrit/commit/42374f1ed7deea4afdfd9b00cbf61b0a292759d8))
* **sdk:** enforce rule ports in the JS and Python SDKs ([#562](https://github.com/mileszim/seekrit/issues/562)) ([f9264ce](https://github.com/mileszim/seekrit/commit/f9264ce3300ee60b74cf6dd52d74af37e09c2cd3))

## [0.9.0](https://github.com/mileszim/seekrit/compare/sdk-js-v0.8.1...sdk-js-v0.9.0) (2026-10-27)


### ⚠ BREAKING CHANGES

* **auth:** keep service-token private keys off the wire ([#542](https://github.com/mileszim/seekrit/issues/542))

### Bug Fixes

* **auth:** keep service-token private keys off the wire ([#542](https://github.com/mileszim/seekrit/issues/542)) ([109d2fa](https://github.com/mileszim/seekrit/commit/109d2fa9a5acbde593d5a96690a2613f1d9d1388))

## [0.8.1](https://github.com/mileszim/seekrit/compare/sdk-js-v0.8.0...sdk-js-v0.8.1) (2026-10-27)


### Bug Fixes

* **sdk-js:** release Vite plugin optional configuration fix ([#540](https://github.com/mileszim/seekrit/issues/540)) ([0655b06](https://github.com/mileszim/seekrit/commit/0655b062a492989a13560dd29c51abc6daafc820))

## [0.8.0](https://github.com/mileszim/seekrit/compare/sdk-js-v0.7.0...sdk-js-v0.8.0) (2026-10-04)


### Features

* **vault:** end-user credential custody — API keys, logins, OAuth, browser sessions, webhooks ([#494](https://github.com/mileszim/seekrit/issues/494)) ([9ceb6de](https://github.com/mileszim/seekrit/commit/9ceb6de0325943b2ad0e3d2840b93e67d538071f))

## [0.7.0](https://github.com/mileszim/seekrit/compare/sdk-js-v0.6.0...sdk-js-v0.7.0) (2026-08-23)


### Features

* **sdk-js:** Cloudflare Computer egress gateway, with signed policy ([#268](https://github.com/mileszim/seekrit/issues/268)) ([e8703bc](https://github.com/mileszim/seekrit/commit/e8703bc0c52fcc013da0c5f204127fc2c42d9270))

## [0.6.0](https://github.com/mileszim/seekrit/compare/sdk-js-v0.5.0...sdk-js-v0.6.0) (2026-08-23)


### Features

* **sdk-js:** React integration — server-component reads and a placeholder route handler ([#269](https://github.com/mileszim/seekrit/issues/269)) ([3dcc839](https://github.com/mileszim/seekrit/commit/3dcc839a11345eddd35a8316f4d990331bc931e8))
* **sdk-js:** Vite plugin that resolves an environment into the build ([#270](https://github.com/mileszim/seekrit/issues/270)) ([306a96a](https://github.com/mileszim/seekrit/commit/306a96ac7e9e6e0b5e89893874c89774b6854af6))

## [0.5.0](https://github.com/mileszim/seekrit/compare/sdk-js-v0.4.0...sdk-js-v0.5.0) (2026-08-20)


### Features

* **sdk-js:** Mastra adapter — per-request credentials and per-tool scoping ([#255](https://github.com/mileszim/seekrit/issues/255)) ([857a7a3](https://github.com/mileszim/seekrit/commit/857a7a3bb70521cecbb3145dc8428f6e8dbaed5f))

## [0.4.0](https://github.com/mileszim/seekrit/compare/sdk-js-v0.3.0...sdk-js-v0.4.0) (2026-08-20)


### Features

* **sdks:** in-process placeholder injection, and LangChain middleware ([#253](https://github.com/mileszim/seekrit/issues/253)) ([c56f13f](https://github.com/mileszim/seekrit/commit/c56f13f4e786491bff80f2bd25cfe3a5ba70d49f))

## [0.3.0](https://github.com/mileszim/seekrit/compare/sdk-js-v0.2.0...sdk-js-v0.3.0) (2026-07-25)


### Features

* secret references — expand ${OTHER_SECRET} at read time ([#156](https://github.com/mileszim/seekrit/issues/156)) ([d17adab](https://github.com/mileszim/seekrit/commit/d17adab6198da3b155083a607e974317bcd54b91))

## [0.2.0](https://github.com/mileszim/seekrit/compare/sdk-js-v0.1.0...sdk-js-v0.2.0) (2026-07-19)


### Features

* **sdks:** add read-path language SDKs (Python, Go, JS/TS, Ruby) ([#116](https://github.com/mileszim/seekrit/issues/116)) ([94a8403](https://github.com/mileszim/seekrit/commit/94a840312a2d8804a5deb775c84e32ff65be7e54))
