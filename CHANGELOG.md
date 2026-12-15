# Changelog

## [0.2.1](https://github.com/daelmaselli/imageria/compare/v0.2.0...v0.2.1) (2026-12-15)


### Bug Fixes

* **dashboard:** place acknowledge control in service details ([f875228](https://github.com/daelmaselli/imageria/commit/f875228de8e42c6c411733646ae0f6a20eb9d401))
* **notifications:** keep runtime findings active without email ([8ae26a9](https://github.com/daelmaselli/imageria/commit/8ae26a9df45c5cde5e80cf689ec1f3251a60e39f))

## [0.2.0](https://github.com/daelmaselli/imageria/compare/v0.1.0...v0.2.0) (2026-12-15)


### Features

* **dashboard:** add runtime summary cards ([c701aa1](https://github.com/daelmaselli/imageria/commit/c701aa16292bba8476c36dc7f7918eb981dcac44))
* **dashboard:** improve runtime stack overview ([dd7a0e9](https://github.com/daelmaselli/imageria/commit/dd7a0e9230201807766357e3e1a7dfca03030b69))
* **dashboard:** show acknowledged finding counts ([c406386](https://github.com/daelmaselli/imageria/commit/c4063866683020c21ffa409f87704a0941902e5c))
* **devel:** publish devel for amd64 and arm64 ([d3802c7](https://github.com/daelmaselli/imageria/commit/d3802c71b7e77bde405b4652039018e5b61dafdf))
* **devel:** publish moving devel image tag ([6fd8c29](https://github.com/daelmaselli/imageria/commit/6fd8c2934708e910652653a9341dda98cf943261))
* **notifications:** report Docker disk usage findings ([76d834d](https://github.com/daelmaselli/imageria/commit/76d834d3b5d773fc86c689b4b4d50e71bb65cecf))
* **notifications:** send runtime reports by email ([4beeac2](https://github.com/daelmaselli/imageria/commit/4beeac2f45d7418be874e4e6b5a19a31f9eecebc))
* **runtime:** report Docker disk usage ([2b8f607](https://github.com/daelmaselli/imageria/commit/2b8f6072f73f6fa95d3e8a124ce7290673e0470d))
* **scheduler:** run node checks from cron schedules ([d0c587f](https://github.com/daelmaselli/imageria/commit/d0c587f5315811e7eace13447c315ad37bde87a0))


### Bug Fixes

* **dashboard:** clarify acknowledgements and disk summary ([5671d00](https://github.com/daelmaselli/imageria/commit/5671d00c3824bcc4d4919acada2ace3a117f66a9))
* **dashboard:** define provenance state in service renderer ([221fb75](https://github.com/daelmaselli/imageria/commit/221fb75a4e599d5e63a218caa7cd8448a91c3a9b))
* **dashboard:** explain incomplete local provenance status ([6c7e5d6](https://github.com/daelmaselli/imageria/commit/6c7e5d6997ba1fce896cba2b86d2bcff067515cd))
* **dashboard:** render Docker usage summary markup ([b505b92](https://github.com/daelmaselli/imageria/commit/b505b92691e40dd362815b75786dc259e91dcce8))
* **registry:** lower Docker Hub request interval ([08f278c](https://github.com/daelmaselli/imageria/commit/08f278cf67042c982e8be3841dbd1c21446fa7c8))
* **runtime:** require exact provenance for rebuild alerts ([ce5f2b2](https://github.com/daelmaselli/imageria/commit/ce5f2b2dfd93de07b9a575c5c5ae469c0a9fc0db))
* **ui:** remove stale local and remote labels ([43b2640](https://github.com/daelmaselli/imageria/commit/43b26407d82c9ff8d901dacd9128e1e72646c0a6))

## [0.1.0](https://github.com/daelmaselli/imageria/compare/v0.0.1...v0.1.0) (2026-12-10)


### Features

* **devel:** add make target for development publishing ([2acccff](https://github.com/daelmaselli/imageria/commit/2acccffc92398a7f47ba036e199b8c467931285a))
* **release:** automate semver and image publishing ([51cbb33](https://github.com/daelmaselli/imageria/commit/51cbb3340c156db3bb4cec44bcfcf3eb33c76a5a))


### Bug Fixes

* **registry:** slow requests to reduce rate limiting ([7b5e240](https://github.com/daelmaselli/imageria/commit/7b5e24063073e72dcef18b2eb007bddef1560427))
* **registry:** throttle and deduplicate remote checks ([5a09ac2](https://github.com/daelmaselli/imageria/commit/5a09ac2beb2dcc6a542ded529f63f51db1f792da))
* **release:** correct initial release ([7c00cf8](https://github.com/daelmaselli/imageria/commit/7c00cf87ca378c95f4221f7fd86bc31dca02dcbc))
* resume registry checks after rate limits ([ba6e3b1](https://github.com/daelmaselli/imageria/commit/ba6e3b1df84ca2deeb4b0f7a6c5fb5923a571798))
* retry rate-limited Skopeo queries ([d2b40d7](https://github.com/daelmaselli/imageria/commit/d2b40d7b6697deabd5cf7429f44c2271bc056382))
* stop retries when Docker Hub pull quota is exhausted ([f63756a](https://github.com/daelmaselli/imageria/commit/f63756a8e726cdcd03c4460259e827364b490e69))


### Performance Improvements

* run registry and lifecycle checks before Renovate ([28e1714](https://github.com/daelmaselli/imageria/commit/28e171467183bc11d9b1bb4482226329a4b57585))
