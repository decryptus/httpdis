# Contributor documentation

- [Development guide](docs/contributing.md)
- [REVIEW](docs/REVIEW.md)
- [architecture review 2026 09 27](docs/architecture-review-2026-09-27.md)

For installation, configuration and operation, use the [user documentation](README.md).

## TypeScript clients

Run `npm ci --ignore-scripts`, `npm test` and `node check-pack.mjs` in
`typescript/` with Node 22. The CI job builds strict ESM declarations and
runs Node's test runner against compiled exports. Check each package's
file list before distribution. The packages are private development
versions. Keep their versioning independent of Python releases.
