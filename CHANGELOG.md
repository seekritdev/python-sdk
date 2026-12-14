# Changelog

## [0.17.0](https://github.com/mileszim/seekrit/compare/sdk-python-v0.16.1...sdk-python-v0.17.0) (2026-12-14)


### ⚠ BREAKING CHANGES

* the JS SDK requires Node 22+, the Ruby SDK Ruby 3.3+, the Python SDK Python 3.11+, and the Elixir SDK OTP 27+.

### Continuous Integration

* fix recurring workflow failures; drop end-of-life SDK runtimes ([#811](https://github.com/mileszim/seekrit/issues/811)) ([084914f](https://github.com/mileszim/seekrit/commit/084914f8a6cb6a66ec52854a50da54800318ac78))

## [0.16.1](https://github.com/mileszim/seekrit/compare/sdk-python-v0.16.0...sdk-python-v0.16.1) (2026-12-08)


### Dependencies

* **deps:** bump the rust group across 8 directories with 9 updates ([#756](https://github.com/mileszim/seekrit/issues/756)) ([d4aef1a](https://github.com/mileszim/seekrit/commit/d4aef1a9e76ff2713bf76ce897a4b04ac9ce0e71))

## [0.16.0](https://github.com/mileszim/seekrit/compare/sdk-python-v0.15.0...sdk-python-v0.16.0) (2026-12-05)


### Features

* **clients:** resolve ML-KEM-1024 with existing workload credentials ([#710](https://github.com/mileszim/seekrit/issues/710)) ([9f677cb](https://github.com/mileszim/seekrit/commit/9f677cb2bb737c001150ef0192f1a3c98a9e21c5))

## [0.15.0](https://github.com/mileszim/seekrit/compare/sdk-python-v0.14.0...sdk-python-v0.15.0) (2026-11-12)


### Features

* substitute placeholders inside Authorization: Basic credentials ([#593](https://github.com/mileszim/seekrit/issues/593)) ([b0cf4b6](https://github.com/mileszim/seekrit/commit/b0cf4b66dc23d365667a591664c5307088a1954a))

## [0.14.0](https://github.com/mileszim/seekrit/compare/sdk-python-v0.13.0...sdk-python-v0.14.0) (2026-11-11)


### Features

* **site:** one category sentence across site, llms.txt and package descriptions ([#580](https://github.com/mileszim/seekrit/issues/580)) ([7a3eb05](https://github.com/mileszim/seekrit/commit/7a3eb055806625b225f3f86491b54969a8c9fdda))

## [0.13.0](https://github.com/mileszim/seekrit/compare/sdk-python-v0.12.0...sdk-python-v0.13.0) (2026-11-08)


### ⚠ BREAKING CHANGES

* **sdk:** enforce rule ports in the JS and Python SDKs ([#562](https://github.com/mileszim/seekrit/issues/562))

### Features

* **sdk:** enforce rule ports in the JS and Python SDKs ([#562](https://github.com/mileszim/seekrit/issues/562)) ([f9264ce](https://github.com/mileszim/seekrit/commit/f9264ce3300ee60b74cf6dd52d74af37e09c2cd3))

## [0.12.0](https://github.com/mileszim/seekrit/compare/sdk-python-v0.11.0...sdk-python-v0.12.0) (2026-10-27)


### ⚠ BREAKING CHANGES

* **auth:** keep service-token private keys off the wire ([#542](https://github.com/mileszim/seekrit/issues/542))

### Bug Fixes

* **auth:** keep service-token private keys off the wire ([#542](https://github.com/mileszim/seekrit/issues/542)) ([109d2fa](https://github.com/mileszim/seekrit/commit/109d2fa9a5acbde593d5a96690a2613f1d9d1388))

## [0.11.0](https://github.com/mileszim/seekrit/compare/sdk-python-v0.10.0...sdk-python-v0.11.0) (2026-09-30)


### Features

* **sdk-python:** Add Cloudflare Python Workers support ([#492](https://github.com/mileszim/seekrit/issues/492)) ([e003873](https://github.com/mileszim/seekrit/commit/e00387325ddc6d17af7d882477bff8cde9b9c16a))

## [0.10.0](https://github.com/mileszim/seekrit/compare/sdk-python-v0.9.0...sdk-python-v0.10.0) (2026-09-18)


### Features

* **litellm:** a custom secret manager, and a proxy bundle for the gateway's egress ([#418](https://github.com/mileszim/seekrit/issues/418)) ([b6c0f9e](https://github.com/mileszim/seekrit/commit/b6c0f9ecced8a4bac8024efa8e62f0f4a27818f9))

## [0.9.0](https://github.com/mileszim/seekrit/compare/sdk-python-v0.8.0...sdk-python-v0.9.0) (2026-09-18)


### Features

* **sdk-python:** TypeSafe integration, via an httpx2 transport binding ([#432](https://github.com/mileszim/seekrit/issues/432)) ([e39c092](https://github.com/mileszim/seekrit/commit/e39c0929284cc9c19ce404fb0476536b362f4d03))

## [0.8.0](https://github.com/mileszim/seekrit/compare/sdk-python-v0.7.0...sdk-python-v0.8.0) (2026-09-13)


### Features

* **sdk-python:** native CrewAI integration ([#389](https://github.com/mileszim/seekrit/issues/389)) ([b2ab672](https://github.com/mileszim/seekrit/commit/b2ab672910dd22924cbb3b5133ff62d05ac841f1))

## [0.7.0](https://github.com/mileszim/seekrit/compare/sdk-python-v0.6.0...sdk-python-v0.7.0) (2026-08-23)


### Features

* OpenClaw and Hermes Agent integrations ([#279](https://github.com/mileszim/seekrit/issues/279)) ([5b32323](https://github.com/mileszim/seekrit/commit/5b3232332ca3a3ba78cdb9ec15b83868dbfabab8))

## [0.6.0](https://github.com/mileszim/seekrit/compare/sdk-python-v0.5.0...sdk-python-v0.6.0) (2026-08-20)


### Features

* **sdk-python:** Pydantic AI toolset — scope a credential to one tool call ([#256](https://github.com/mileszim/seekrit/issues/256)) ([d0c6ee8](https://github.com/mileszim/seekrit/commit/d0c6ee825c22a35db93069a9cb08bfb9e48a9368))

## [0.5.0](https://github.com/mileszim/seekrit/compare/sdk-python-v0.4.0...sdk-python-v0.5.0) (2026-08-20)


### Features

* **sdks:** in-process placeholder injection, and LangChain middleware ([#253](https://github.com/mileszim/seekrit/issues/253)) ([c56f13f](https://github.com/mileszim/seekrit/commit/c56f13f4e786491bff80f2bd25cfe3a5ba70d49f))

## [0.4.0](https://github.com/mileszim/seekrit/compare/sdk-python-v0.3.0...sdk-python-v0.4.0) (2026-08-20)


### Features

* **sdks/python:** load an environment into a notebook in one call ([#246](https://github.com/mileszim/seekrit/issues/246)) ([6f0c5ce](https://github.com/mileszim/seekrit/commit/6f0c5ce0a79dfb3e9a856c1ae564132967c62d0b))

## [0.3.0](https://github.com/mileszim/seekrit/compare/sdk-python-v0.2.0...sdk-python-v0.3.0) (2026-07-25)


### Features

* secret references — expand ${OTHER_SECRET} at read time ([#156](https://github.com/mileszim/seekrit/issues/156)) ([d17adab](https://github.com/mileszim/seekrit/commit/d17adab6198da3b155083a607e974317bcd54b91))

## [0.2.0](https://github.com/mileszim/seekrit/compare/sdk-python-v0.1.0...sdk-python-v0.2.0) (2026-07-19)


### Features

* **sdks:** add read-path language SDKs (Python, Go, JS/TS, Ruby) ([#116](https://github.com/mileszim/seekrit/issues/116)) ([94a8403](https://github.com/mileszim/seekrit/commit/94a840312a2d8804a5deb775c84e32ff65be7e54))
