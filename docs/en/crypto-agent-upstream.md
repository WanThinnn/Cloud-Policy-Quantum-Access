# Prepare the Crypto Agent native library

Run these commands from the CPQA repository root with Python 3.10 or newer.
Windows and Linux use x86-64 packages. macOS supports both Intel and Apple silicon.
Run the tool in a native shell for the architecture you intend to package.

```sh
# Download the latest published release
python src/crypto_agent/prepare_upstream.py

# Pin a release for reproducible packaging
python src/crypto_agent/prepare_upstream.py --ref v6.0.0 --output-dir src/crypto_agent/target/upstream/pinned

# Build the original upstream source using its Makefile and SDK packager
python src/crypto_agent/prepare_upstream.py --source source --ref v6.0.0 --jobs 4 --output-dir src/crypto_agent/target/upstream/from-source
```

Without `--ref`, a source build fetches the upstream default branch. Use a Git
commit when an exact source revision is required. Source builds require the tools
listed in the upstream README. On Windows, run from an x64 Native Tools prompt
with GNU Make and the upstream dependencies available. The release path verifies
the archive against the SHA-256 digest in GitHub release metadata before unpacking.
Pin releases for controlled rollout and retain the recorded hash.

The default output is `src/crypto_agent/target/upstream/<platform>-<arch>`.
The output directory must be new. The bundle contains the platform shared library,
the matching Windows bridge (`libcircl_ffi.dll` or the older `libcpabe_tkn20.dll`), upstream redistribution notices, and
`upstream-manifest.json`. The manifest records the release tag or resolved Git
commit, archive SHA-256, platform, and individual runtime library hashes. Keep
the runtime libraries beside the agent executable as required by the FFI loader.
Windows also requires the MSVC runtime. This command prepares the library bundle.
Browser registration and installation of the agent executable are separate steps.

## Beta SDK from Actions artifacts

In upstream **Release Library** (`release.yml`), run manually with
`version_file=VERSION-DEV` and wait for the complete run to succeed. Copy the
numeric run ID from `.../actions/runs/<run-id>`.

In CPQA **Build and release Crypto Agent**, choose **Run workflow**, leave
`upstream_tag` blank, and enter that ID in `sdk_run_id`. This consumes the native
SDK artifacts, not the Vault, npm or Python-wheel artifacts. All four native
platforms must be available in the same run. Manual CPQA builds upload installers
and never create a GitHub Release.

Configure repository secret `UPSTREAM_ACTIONS_TOKEN` with read access to Actions
and Contents on `WanThinnn/Hybrid-PQ-CP-ABE`. Cross-repository artifact downloads
require a token with access to the producer repository; see the
[GitHub artifact documentation](https://github.com/actions/download-artifact#download-artifacts-from-other-workflow-runs-or-repositories).
Do not enter tokens in workflow inputs.

`upstream_artifacts.py` pins the run commit, VERSION-DEV and each artifact ID and
digest before the build matrix starts. Each platform rechecks that selection,
the artifact digest, inner `SHA256SUMS.txt` and SDK `VERSION`; missing, expired or
changed artifacts fail without falling back to a release. The resulting runtime
manifest retains this provenance. Leaving `sdk_run_id` blank keeps release mode.

[Upstream source and build requirements](https://github.com/WanThinnn/Hybrid-PQ-CP-ABE-Library)
· [Release v6.0.0](https://github.com/WanThinnn/Hybrid-PQ-CP-ABE-Library/releases/tag/v6.0.0)
