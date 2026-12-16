# Security

**Found a vulnerability in the runner?** Report it privately: open the Security tab of this repository on GitHub and choose
"Report a vulnerability". Please don't open a public issue.

- Fixes go into a new release. Only the latest release gets them.
- Please test only against your own systems.

## Check a download

This repository's release workflow builds every binary and image, and GitHub signs a statement about the commit they came
from. With the [GitHub CLI](https://cli.github.com):

```sh
gh attestation verify codiprobe_linux_amd64 --repo codiprobe/runner
gh attestation verify oci://ghcr.io/codiprobe/runner:VERSION --repo codiprobe/runner
```

`SHA256SUMS` holds the checksums, and `codiprobe.cdx.json` lists every module in the binaries (CycloneDX SBOM). To build the same
bytes yourself, check out the tag and use the Go version in `go.mod`:

```sh
VERSION=vX.Y.Z release/build.sh
```
