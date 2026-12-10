# Changesets

Every change to the Go code or `go.mod` needs a changeset: run `pnpm changeset`, choose the bump and describe the change.
Merging to `main` makes the release workflow bump the version, write `CHANGELOG.md`, tag `vX.Y.Z` and create the GitHub
Release. A documentation-only change needs none.
