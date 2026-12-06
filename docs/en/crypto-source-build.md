# Native library and Vault plugin: releases and source builds

[Tiếng Việt](../vi/crypto-source-build.md)

Docker defaults to the upstream Vault release ZIP containing the matched plugin
and native library. `CRYPTO_SOURCE=release` selects this path;
`CRYPTO_RELEASE=latest` selects the latest stable release, while
`CRYPTO_RELEASE=tags/v6.2.0` selects a tag. Optional `CRYPTO_RELEASE_SHA256` pins
the expected Vault ZIP digest. Missing/unverified artifacts fail the build;
there is no silent source fallback. No plugin source, headers, or binaries are
vendored under `src/`.

`docker/fetch-crypto-release.py` verifies the GitHub SHA-256 digest, package
VERSION, safe extraction paths and x86_64 ELF architecture. Both web and Vault
use the pair from that ZIP. Upstream notices are retained under
`/opt/cpqa/crypto/notices`; release/tag/digest provenance is in `source.env`.
CI resolves one tag/digest for its smoke test and both published images.

## Clone, build, and update

```bash
git clone https://github.com/WanThinnn/Cloud-Policy-Quantum-Access.git
cd Cloud-Policy-Quantum-Access
# Prepare .env and certificates using the existing deployment instructions.
python start.py build
python start.py up
# Update CPQA, fetch the selected release, build, and recreate services:
python start.py update
```

Place `--prod` before the command to use production Compose. Both development
and production build web/Vault images using the selected artifacts. Production uses the local image tags
`cpqa-web:local` and `cpqa-vault:local`; its pull step skips services that have a
build definition. Always run build before up after cloning.

Cloning CPQA downloads only CPQA. Docker downloads crypto during image build;
no adjacent library checkout or host C++/Rust/Go toolchain is required.
Linux AMD64 is the supported Docker platform. Source toolchains are only needed
when explicitly selecting the source stage below.

## Cache and artifact synchronization

In release mode, remote ADD revalidates release metadata before cache reuse.
To compile instead, set `CRYPTO_SOURCE=source` in deployment configuration and
run `python start.py build`. The source stage uses the Docker build argument
`CRYPTO_REPOSITORY` and invokes `make shared` followed by `make vault`:
current upstream's Vault target requires an already-built shared core.

In this explicit source mode, BuildKit fetches Git through `ADD --keep-git-dir=true`, resolves HEAD
on each build, and uses the resolved commit as its cache identity. A new upstream
commit therefore rebuilds crypto even if CPQA has not changed; `--no-cache` is not
needed to refresh source. An unchanged HEAD reuses the crypto stage. Cargo/Go
caches reduce subsequent build time. `CRYPTO_BUILD_JOBS` in the Compose
environment controls parallelism (default 4; use 2 on machines with limited RAM).
Resolving the latest upstream HEAD requires network access even for cached builds.

The common `crypto-builder` stage supplies the `web`, `vault`, and
`crypto-artifacts` targets. Its native `.so` and plugin come from one release ZIP
or one source checkout. In source mode the actual commit/version are recorded **after building** in
`/opt/cpqa/crypto/source.env` for inspection; this is output metadata, not a source
pin. Override the upstream URL with the Docker build argument `CRYPTO_REPOSITORY`
when needed.

The web library lives in `/opt/cpqa/crypto/lib`, outside the development `/app`
bind mount. `CPABE_LIBRARY_DIR` points the ctypes consumer there. The old anonymous
`/app/lib` volume is no longer used. On each start, the Vault entrypoint refreshes
the executable and matching `.so` in the plugin volume so existing volumes cannot
hide artifacts from the new image. Web reads that executable to register its
SHA256 with Vault.

Update runs git pull --ff-only and builds before recreating services. Build
failures stop before up. It downloads release ZIPs by default, without patching CGO paths
or overwriting local plugin source. Vault data, credentials, trust roots, master
keys, AC17/TKN20 mounts, and KV public keys are preserved. Upstream 6.0.0 includes
legacy plugin storage reads in `plugin/authority.go`; following HEAD does not
establish compatibility of every future revision with deployment data. Do not
call setup to test an upgrade against existing authorities.

CPQA does not patch upstream source, headers, ABI, plugin endpoints or storage
formats. Before calling the upstream Makefile, the build checks that tracked
source matches HEAD. `source.env` records `CRYPTO_CPQA_PATCHES=none` alongside
the resolved repository/commit/version. Required library changes must be made
and tested in the library project, not injected during this application's build.
See [upstream integration requirements](covercrypt-upstream-requirements.md).

## Verification and export

```bash
docker build --platform linux/amd64 --target crypto-test -f docker/Dockerfile -t cpqa-crypto-test:latest .
docker build --platform linux/amd64 --target vault -f docker/Dockerfile -t cpqa-vault-test:latest .
python tests/smoke_crypto_image.py --image cpqa-vault-test:latest
python -m unittest discover -s tests -p test_crypto_build.py -v
python -m unittest discover -s tests -p test_crypto_release.py -v
```

`crypto-test` explicitly builds source and runs upstream native/Go tests with real cryptography
and disposable data in the build container. The smoke test creates and removes
a separate Vault container, checks AC17/TKN20/CoverCrypt HTTP encryption/decryption with and
without signatures, verifies allow/deny and additive dimension/value growth with historical reads, and checks stale artifact
replacement. Neither test uses deployment databases, Vault services, storage, or
volumes. These checks do not establish compatibility with every existing
ciphertext in a deployment.

Upstream v6.0.0 includes native CoverCrypt and the Vault plugin adapter. Vault
setup requires `config_json` describing authority dimensions; native setup reads
the configured JSON file through `HCPABE_COVERCRYPT_CONFIG`. Both expose
`classic`, `post_quantum`, and `hybridized` CoverCrypt modes. The optional Vault
`pqc` flag controls ML-DSA signing separately from the CoverCrypt KEM mode.

CPQA integrates CoverCrypt using validated dimensions derived from active database
attributes, a bounded policy compiler, per-file scheme metadata, and the Vault or
native backend selected by deployment configuration. Building the upstream
artifacts alone does not initialize the application authority or configure the
database-derived dimensions. See the [CoverCrypt lifecycle guide](covercrypt-configuration-lifecycle.md),
[integration plan](covercrypt-integration-plan.md), and [upstream contract](covercrypt-vault-contract.md).

The `scripts/build_plugin_for_docker.sh` and `.ps1` helpers export the
`crypto-artifacts` target to `build/crypto/`, including `lib/`, `plugin/`, and
`source.env`. Host Python on Windows still needs an upstream Windows Makefile
build; set `CPABE_LIBRARY_DIR` to its `lib/` directory containing both the main
DLL and `libcpabe_tkn20.dll`. Linux Docker artifacts cannot replace Windows DLLs.
