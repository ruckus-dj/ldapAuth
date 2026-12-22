# Release process

Use SemVer. While pre-1.0, bump minor for behavior changes and patch for backwards-compatible fixes. Never move a published tag.

1. Branch from main. Update VERSION, CHANGELOG.md (heading `## vX.Y.Z`) and examples. Keep vendor in sync with go.mod.
2. Run `go vet -mod=vendor ./...`, `go test -mod=vendor -race -count=3 ./...`, then `TRAEFIK=/absolute/path/to/traefik python3 integration/traefik.py` with OpenSSL and Traefik 3.8.3. The last test uses only loopback fixtures.
3. Merge a green PR into this repository’s main. Fast-forward your local main. Check the main workflow and `git status` before tagging.
4. Run `git tag -a "$(cat VERSION)" -m "ldapAuth $(cat VERSION)"` and `git push origin "refs/tags/$(cat VERSION)"`. The tag workflow verifies the code and publishes GitHub release notes from the changelog.
5. Confirm the release and tag commit. Check catalog indexing separately from GitHub Releases. Keep the traefik-plugin topic and Issues enabled. Test the exact remote version in isolation before enabling it in production. Unpack the tagged archive and run the integration test from its root using localPlugins before rollout. Roll back by restoring the previous artifact and configuration, not by retagging.
