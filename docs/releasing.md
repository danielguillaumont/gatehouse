# Releasing

A release is a tag at the commit the evaluation workflow measured (D-056), plus a
GitHub release. Publishing the release runs `.github/workflows/release.yml` (D-063):

| Job | What it publishes |
|---|---|
| `dist` | sdist, wheel and a CycloneDX 1.5 SBOM (`gatehouse-<version>.cdx.json`, from `uv.lock`) as release assets, with build-provenance and SBOM attestations |
| `image` | `ghcr.io/danielguillaumont/gatehouse:<version>` (and `<major>.<minor>`), with BuildKit provenance and SBOM plus a GitHub attestation, but only if the repository variable `GHCR_PUBLISH` is `true` (it's always built and smoke-tested) |
| `pypi` | the sdist and wheel on PyPI through trusted publishing, but only if the repository variable `PYPI_PUBLISH` is `true` |

A push that changes the packaging (`Dockerfile`, `pyproject.toml`, the workflow) and a
manual run without a tag both build and smoke-test everything, but publish nothing. A
manual run with `tag: vX.Y.Z` publishes the assets of that existing release, as if it
had just been published (`gh workflow run release.yml -f tag=vX.Y.Z`).

## Steps

1. Bump `version` in `pyproject.toml` and `src/gatehouse/__init__.py`, then `uv lock`.
   Commit.
2. Run the evaluation workflow on that commit and write up the numbers
   (`docs/evaluation.md`, README).
3. Tag the evaluated commit: `git tag -a vX.Y.Z <sha> -m "gatehouse X.Y.Z"` and
   `git push origin vX.Y.Z`.
4. `gh release create vX.Y.Z --verify-tag --notes-file notes.md`. The `dist` job
   refuses to publish if the tag and the package version differ.

## One-time setup (owner)

- **PyPI.** On pypi.org, add a pending trusted publisher for project `gatehouse`:
  owner `danielguillaumont`, repository `gatehouse`, workflow `release.yml`,
  environment `pypi`. In the repository settings, create the environment `pypi`
  (requiring a reviewer is a good idea), then set the repository variable
  `PYPI_PUBLISH` to `true`. Until then, the `pypi` job is skipped, and installing
  works from git: `uv tool install git+https://github.com/danielguillaumont/gatehouse`.
  The name `gatehouse` on PyPI must be free or yours; check before the first release.
- **GHCR.** Set the repository variable `GHCR_PUBLISH` to `true` to push the image.
  Then check the package's visibility under Packages → gatehouse → Package settings,
  and choose public or private as you want it.

## Verifying a release

```sh
gh release download vX.Y.Z -R danielguillaumont/gatehouse -p '*.whl'
gh attestation verify gatehouse-X.Y.Z-py3-none-any.whl -R danielguillaumont/gatehouse
gh attestation verify oci://ghcr.io/danielguillaumont/gatehouse:X.Y.Z -R danielguillaumont/gatehouse
```

Each command exits 0 when the attestation verifies (recent `gh` versions print nothing
then; add `--format json` to see the statements). For the SBOM attestation, add
`--predicate-type https://cyclonedx.org/bom`. v0.5.0's assets were attested by a manual
run of `release.yml` from `main` for the tag (D-063), so their signer is
`release.yml@refs/heads/main`. Releases after it are signed from the release event.

The SBOM lists the locked runtime dependencies for every extra. The container image
installs only the `http` and `sentinel` extras, with hashes from the same lock.
