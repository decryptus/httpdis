# Contributor documentation

This guide is for people changing or maintaining httpdis. For installation, configuration and everyday use, start with the [user documentation](https://github.com/decryptus/httpdis/blob/master/README.md).

## Development and publication

```sh
python -m pip install -e . mock
python -m unittest discover -s tests -v
python -m pip install build twine
python -m build
python -m twine check --strict dist/*
```

Update `VERSION`, `RELEASE` and `setup.yml` together. After tests and distribution
validation succeed, the master publication workflow creates `vX.Y.Z` and uploads
via Trusted Publishing (`decryptus/httpdis`, `pypi.yml`, environment `pypi`).
Already-tagged versions are not replaced by ordinary master commits.

License: GPL-3.0-or-later. Original authors and Wazo/Proformatique copyrights are
preserved in the source files.

See the [September 2026 code and architecture review](https://github.com/decryptus/httpdis/blob/master/docs/REVIEW.md) (French).

## Documentation rules

Keep user instructions and contributor material separate. The repository [engineering requirements](https://github.com/decryptus/httpdis/blob/master/AGENTS.md) define the review and validation rules. Preserve user-facing compatibility, security and recovery guidance when moving internal explanations.

## Propagate shared-library releases

A stable release of Sonicprobe, DWho or HTTPdis includes a consumer follow-up.
After confirming the package and matching immutable tag, discover the current
dependent repositories and inspect existing update PRs. Raise maintained minimum
requirements or exact pins to the adopted release, even when an older `>=` bound
already permits it. Preserve extras, environment markers and supported Python
versions. An incompatible upper bound or interpreter requirement needs a reviewed
compatibility decision, not a forced resolver override.

Update coupled source SHAs, locks and verified archive hashes, expected installed
environments, examples and user documentation in the same PR. Keep historical
release records and explicitly tested legacy/rollback fixtures unchanged. Update
a separately qualified component set together instead of replacing one pin in it.
Run collection guards, installed-package and relevant consumer/integration checks;
review and merge the final tested head under the repository merge policy.

A daily external follow-up checks published stable releases and resumes incomplete
consumer updates. It must reuse existing PRs, avoid concurrent work and report only
changes or actionable blockers. It is not a GitHub release webhook or a guarantee
of immediate propagation. Repository delivery must still record affected consumers
and any remaining publication work. Shared-library cycles must not generate an
endless series of releases: batch dependency updates and retain the existing
release/deployment authorization and qualification gates. Never rewrite a release.

## Session management

Keep identity verification, CSRF validation and revocation in one store
transaction. Management IDs are independent of credentials and storage keys.
The inventory supports older records without a schema migration. Exercise
both the memory store and independent SQLite connections.
