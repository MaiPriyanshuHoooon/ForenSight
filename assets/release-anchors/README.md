# Production trust anchors — PUBLIC halves only

These are the anchors the §17 ceremony produced. Every file here is a **public** artefact:
two Ed25519 public keys, the sealed entitlement blob, and the acquirer manifest with its
signature. **No private seed is here, and none may ever be added** — those live only in
`production-provisioning.json` / `production-release-provisioning.json`, off-repo.

## Why they are not in `src/ForenSight.Modules/Resources/`

The test suite signs licences with the **dev** bundle committed under
`tests/ForenSight.Tests/Resources/` and verifies them against whatever anchor is embedded.
Embedding the production anchors there would need the production private seed committed to
keep those tests passing, which must never happen. So the repository keeps the dev anchors
embedded, and a release build copies these over them immediately before publishing.

    ./run-ceremony.sh --install-anchors     # copy these into Resources/
    dotnet publish ... -c Release           # guard's ReleaseSha256 pins now match
    git checkout src/ForenSight.Modules/Resources/   # put the dev anchors back

`Directory.Build.targets` pins the SHA-256 of each file here, so a release cannot be built
against anything else.
