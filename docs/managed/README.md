# TAM Linux edge clients

TAM edge software is installed on Linux hosts by technicians. A dashboard account is not required to download a reviewed release; enrolling a new device requires a device invitation. Linux amd64 and arm64 are supported by the managed delivery tools. No Windows managed installer is provided here.

There are two different clients:

- **Managed Agent.** Runs as systemd services: a root supervisor (`tam-edge-supervisor@<instance>`) and an unprivileged runtime (`tam-edge@<instance>`). It is installed and maintained with `tam-edge-admin`, and its runtime is updated from signed releases assigned by the Center.
- **Legacy test client.** An earlier manual test tool without managed services or Center-managed updates. It is not upgraded into the managed Agent by any command in this guide.

Documents:

- [INSTALL.md](INSTALL.md): fresh installation, upgrading an existing managed host, stopping and recovery, and the legacy test client.
- [RELEASE.md](RELEASE.md): how releases are authenticated and what each check proves.

Obtain the approved release and the independent verification pins from your TAM coordinator. A download page, checksum file or TLS connection alone does not establish bootstrap trust.

This documentation contains no release approval, pin or selected publisher key. Do not install an unsigned or unapproved candidate.
