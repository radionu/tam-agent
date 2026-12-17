# Release verification

A managed Linux delivery has two parts with separate authorities. Neither part can authorize the other.

## Bootstrap files

The downloader script and, for each architecture, a bootstrap descriptor are authenticated by SHA-256 pins that the coordinator conveys independently of the download location. The descriptor pins the exact administrator (`tam-edge-admin`), supervisor and two systemd unit templates by name, size and SHA-256.

- Download the script with redirects limited to HTTPS and verify the script pin with `sha256sum -c` **before** running the script as root. A failed download or a mismatch means the script is deleted and not run.
- The downloader checks the descriptor pin and every listed file, and only then makes the administrator executable.
- `tam-edge-admin stage` checks the descriptor pin again and inspects the programs without running them.

The same kind of descriptor pin is the only authority for an in-place supervisor upgrade. A runtime signature never authorizes replacing these files.

## Runtime releases

A runtime release contains a canonical manifest, a detached Ed25519 signature (JWS) and standalone Linux runtime programs. The manifest binds the version, source commit, protocols, state formats and each program's exact name, size and SHA-256.

- The publisher public keys are an explicit input supplied by the coordinator as a key-list file, verified against its independent SHA-256 before use. They are never fetched from the release or installed automatically.
- The downloader checks the manifest and signature files against their pins and selects the native program by its listed size and SHA-256. It does not verify the signature.
- `tam-edge-admin stage` verifies the publisher signature, the manifest and the program before anything is reserved. After installation, the supervisor applies the same checks to every runtime update.

## What a check does not prove

Release URLs are immutable. Obtain the approved version, artifact pins and the SHA-256 of the publisher key-list file through the coordinator's reviewed channel. A key fingerprint alone does not authenticate the key-list file given to `stage`.

- An unsigned candidate is never installable, even with matching checksums. Candidates marked unsigned, unapproved, review-only or fixture must not be installed.
- A successful build, a valid signature or a passing local check does not establish installation or rollout approval.
- Local readiness on a host does not prove that the Center accepted the device. The coordinator confirms that separately.

No managed release is approved by this document. Publication, Center import approval, deployment testing and operator acceptance are separate steps.
