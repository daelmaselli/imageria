# Changelog

## [0.2.0](https://github.com/daelmaselli/imageria/compare/v0.1.0...v0.2.0) (2026-12-10)


### Features

* **devel:** publish moving devel image tag ([6fd8c29](https://github.com/daelmaselli/imageria/commit/6fd8c2934708e910652653a9341dda98cf943261))


### Bug Fixes

* **registry:** lower Docker Hub request interval ([08f278c](https://github.com/daelmaselli/imageria/commit/08f278cf67042c982e8be3841dbd1c21446fa7c8))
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
