# Installing and maintaining the managed Linux Agent

This guide is for the technician or administrator of a Linux host. It covers three separate situations. Identify yours first and follow only that section:

| Situation | Section |
|---|---|
| The host has no TAM edge software, and you have a device invitation | [Fresh installation](#fresh-installation) |
| The host already runs a managed Agent installed with `tam-edge-admin` | [Upgrading an existing managed host](#upgrading-an-existing-managed-host) |
| The host runs the earlier manual test client | [Legacy test client](#legacy-test-client) |

Do not mix procedures. A fresh installation never reuses test-client state, and an existing managed instance is never installed again.

Every value written as `<...>` below is a placeholder. Replace it with the exact value from your TAM coordinator. Nothing in this repository is a release approval, a pin or a publisher key.

## Before you start

### What you need from the coordinator

Obtain these through the coordinator's reviewed channel, **not** from the download page or the release that serves the files:

- the approved release and the immutable download address of the downloader script `tam-managed-download.py`;
- the SHA-256 of that script (the *script pin*);
- for your architecture, the exact bootstrap descriptor URL and its SHA-256 (the *descriptor pin*);
- the runtime release base URL and the SHA-256 of the runtime manifest and of its detached signature;
- the publisher key-list file (a JSON array of one or two public keys) and the SHA-256 of that exact file (the *key-list pin*). A key fingerprint alone is not enough: step 3 requires the file's SHA-256;
- the Center audience URL, the telemetry URL and the `owner/repository` name to use;
- for a fresh installation only: a device invitation, delivered privately, and an instance name.

A page, a `SHA256SUMS` file next to the downloads or a valid TLS connection does not establish trust: they come from the same place as the files they describe. If any pin is missing, stop and ask.

Only install a release that the coordinator explicitly approved and that carries a publisher signature. A build or package marked unsigned, unapproved, review-only or fixture is not installable, whatever its checksums.

### Requirements

- Linux with systemd, run as `root`. Use one interactive root login shell running `bash` (`sudo -i`) for the whole procedure, not a script that may echo commands. Do not enable shell tracing (`set -x`).
- Python 3 for the downloader, plus `curl` and `sha256sum`.
- Outbound HTTPS to the download and Center addresses given by the coordinator. No proxy or credential is used.

### How to run the command blocks

An interactive shell does not stop at a failed line: if a multi-line block is pasted, the remaining lines still run. Every block below is therefore written as one gated command list:

- Paste **one block at a time** and wait for it to finish.
- Each block ends by printing either `OK: <step>` or `STOP: <step> ...`. Continue to the next block only after `OK`. On `STOP`, or if neither line appears, do not continue; go to [Stop and report](#stop-and-report) or the recovery section named in the step.
- A missing value (`: "${NAME:?...}"`) aborts the whole block with an error naming the value.
- Later blocks use variables set by earlier blocks. Stay in the same shell. If the shell is closed, set the values again before continuing; for an existing instance continue with [Exit codes and recovery](#exit-codes-and-recovery), never by repeating `stage`.

Do not edit the blocks to drop a check or to continue after a failure.

### Select the architecture

Linux amd64 and arm64 are supported by the managed delivery tools. Map the machine type and use the descriptor pin for that platform only:

```bash
case "$(uname -m)" in
  x86_64) ARCH=amd64 ;;
  aarch64) ARCH=arm64 ;;
  *) ARCH= ;;
esac
if [ -n "$ARCH" ]; then echo "OK: architecture $ARCH"; else echo "STOP: unsupported machine type"; fi
```

The downloader and `tam-edge-admin` refuse a descriptor or program for a different platform. Do not try the other architecture after a refusal.

### Prepare a private working directory

Keep pins, the key list, outputs and the invitation in one directory created for this purpose. It must be owned by root, mode `0700`, and every parent directory must be owned by root and not writable by group or others. Do not use `/tmp`, a shared or network directory, or a directory inside `/var/lib/tam-edge`.

```bash
: "${PRIVATE_DIR:?absolute path of a new root-only directory}" &&
case "$PRIVATE_DIR" in /*) true ;; *) false ;; esac &&
install -d -m 0700 -o root -g root "$PRIVATE_DIR" &&
umask 077 &&
echo "OK: private directory" || echo "STOP: private directory not prepared"
```

## Fresh installation

### 1. Download and verify the downloader

Download the script as root into the private directory and check the independent script pin **before** running it:

```bash
: "${PRIVATE_DIR:?private directory from the preparation step}" &&
: "${DOWNLOADER_URL:?approved immutable downloader URL}" &&
: "${DOWNLOADER_SHA256:?independent script pin}" &&
DOWNLOADER=$PRIVATE_DIR/tam-managed-download.py &&
rm -f "$DOWNLOADER" &&
if curl -q --fail --silent --show-error --location --max-redirs 5 \
     --proto '=https' --proto-redir '=https' --tlsv1.2 \
     --output "$DOWNLOADER" "$DOWNLOADER_URL" &&
   printf '%s  %s\n' "$DOWNLOADER_SHA256" "$DOWNLOADER" | sha256sum -c --strict -; then
  echo "OK: downloader verified"
else
  rm -f "$DOWNLOADER"; echo "STOP: downloader download or verification failed"
fi
```

- `-q` must stay the first option: it makes `curl` ignore any `.curlrc` file, so no inherited setting changes the request.
- Release downloads answer with a redirect to the file's storage address. `--location --max-redirs 5` follows it, and `--proto-redir '=https'` refuses any redirect that is not HTTPS. Without `--location` the download is empty and the pin check fails.
- `--fail` treats an HTTP error as a failure instead of saving the error page.

Continue only after `OK: downloader verified`. On any failure the block deletes the file. Do not run it, do not download it another way, and report the failure. The pin is the only proof that the file is correct; a successful HTTPS download proves nothing about its content.

### 2. Download and verify the bootstrap and runtime files

```bash
: "${PRIVATE_DIR:?private directory from the preparation step}" &&
: "${DOWNLOADER:?downloader path from step 1}" &&
: "${DOWNLOADER_SHA256:?independent script pin}" &&
: "${DESCRIPTOR_URL:?approved descriptor URL for this architecture}" &&
: "${DESCRIPTOR_SHA256:?independent descriptor pin for this architecture}" &&
: "${RUNTIME_BASE_URL:?approved runtime release URL, no trailing slash}" &&
: "${MANIFEST_SHA256:?independent runtime manifest pin}" &&
: "${SIGNATURE_SHA256:?independent detached signature pin}" &&
INPUT= &&
if printf '%s  %s\n' "$DOWNLOADER_SHA256" "$DOWNLOADER" | sha256sum -c --strict --quiet - &&
   python3 -I "$DOWNLOADER" --descriptor-url "$DESCRIPTOR_URL" \
     --descriptor-sha256 "$DESCRIPTOR_SHA256" \
     --runtime-base-url "$RUNTIME_BASE_URL" \
     --manifest-sha256 "$MANIFEST_SHA256" \
     --signature-sha256 "$SIGNATURE_SHA256" > "$PRIVATE_DIR/download.txt"; then
  cat "$PRIVATE_DIR/download.txt"
  INPUT=$(sed -n 's/^Pinned download directory: //p' "$PRIVATE_DIR/download.txt")
fi &&
if [ -n "$INPUT" ] && [ -d "$INPUT/runtime" ]; then
  echo "OK: downloaded $INPUT"
else
  INPUT=; echo "STOP: download or verification refused"
fi
```

The block checks the script pin again immediately before running the script. The downloader only downloads and verifies. It requires root, checks every file against the pins, and prints a protected directory under `/var/lib/tam-edge/bootstrap-downloads/`. It installs, enrolls and starts nothing, and changes no trust. On any failure it removes its partial download and prints a fixed refusal; do not retry with different pins.

On `OK`, `INPUT` is the `Pinned download directory` printed by the downloader. It contains `bootstrap-descriptor.json`, `assets/` with exactly four files and `runtime/`.

### 3. Verify the publisher key list

Place the coordinator's key-list file in the private directory as `publisher-keys.json` and compare it with the independently supplied key-list pin:

```bash
: "${PRIVATE_DIR:?private directory from the preparation step}" &&
: "${PUBLISHER_KEYS_SHA256:?independent SHA-256 of the key-list file}" &&
PUBLISHER_KEYS=$PRIVATE_DIR/publisher-keys.json &&
if [ -f "$PUBLISHER_KEYS" ] && [ ! -L "$PUBLISHER_KEYS" ] &&
   chmod 0600 "$PUBLISHER_KEYS" &&
   printf '%s  %s\n' "$PUBLISHER_KEYS_SHA256" "$PUBLISHER_KEYS" | sha256sum -c --strict -; then
  echo "OK: publisher key list verified"
else
  PUBLISHER_KEYS=; echo "STOP: publisher key list missing or not matching"
fi
```

The SHA-256 of the whole file is required. Comparing a key fingerprint, or reading the keys by eye, does not complete this step. Never take a publisher key or a key-list pin from the release, the download page or the same message as the files.

### 4. Stage

Staging checks every byte, the bootstrap descriptor pin, the publisher signature of the runtime manifest, and the runtime program before it reserves the instance. It creates no account and starts no service.

```bash
: "${ARCH:?architecture from the selection step}" &&
: "${INPUT:?download directory from step 2}" &&
: "${DESCRIPTOR_SHA256:?independent descriptor pin for this architecture}" &&
: "${PUBLISHER_KEYS:?verified key list from step 3}" &&
: "${INSTANCE:?instance name from the coordinator}" &&
: "${AUDIENCE:?approved Center audience URL}" &&
: "${TELEMETRY:?approved telemetry URL}" &&
: "${REPOSITORY:?approved owner/repository}" &&
ADMIN=$INPUT/assets/tam-edge-admin && PLAN= &&
if "$ADMIN" stage --instance "$INSTANCE" \
     --bootstrap-descriptor "$INPUT/bootstrap-descriptor.json" \
     --descriptor-sha256 "$DESCRIPTOR_SHA256" --bundle-dir "$INPUT/assets" \
     --publisher-keys "$PUBLISHER_KEYS" \
     --manifest "$INPUT/runtime/tam-edge-runtime.manifest.json" \
     --signature "$INPUT/runtime/tam-edge-runtime.manifest.json.jws" \
     --artifact "$INPUT/runtime/tam-edge-linux-$ARCH" \
     --audience "$AUDIENCE" --telemetry "$TELEMETRY" --repository "$REPOSITORY" \
     > "$PRIVATE_DIR/stage.json"; then
  PLAN=$(python3 -I -c 'import json, sys; print(json.load(sys.stdin)["plan_id"])' < "$PRIVATE_DIR/stage.json") || PLAN=
else
  echo "stage exit $?"
fi &&
if [ -n "$PLAN" ]; then echo "OK: staged instance $INSTANCE plan $PLAN"; else echo "STOP: stage refused"; fi
```

Instance names use lower-case letters, digits and `-`, start with a letter or digit, and have at most 23 characters. Options are written as `--name value`; `--name=value` is refused.

On `OK`, `PLAN` holds the `plan_id` from the output. Write the instance name and plan id down; every later command uses this same pair. If the shell is closed later, set both again before continuing:

```bash
: "${INSTANCE:?instance name}" && : "${PLAN:?plan_id from stage.json}" && echo "OK: instance $INSTANCE plan $PLAN"
```

Run `stage` only once per instance. If it was interrupted before printing a `plan_id`, running the same command again is safe. If it refuses because the instance already exists, stop and contact the coordinator; do not choose another instance name to get around it.

### 5. Prepare the invitation file

The invitation must never appear in a command line, an environment variable, shell history, a ticket or a screenshot. Write it to a root-only file without echoing it:

```bash
: "${PRIVATE_DIR:?private directory from the preparation step}" &&
INVITATION_FILE=$PRIVATE_DIR/invitation &&
rm -f "$INVITATION_FILE" &&
( umask 077 && IFS= read -rs -p 'Paste invitation, then Enter: ' v && echo &&
  [ -n "$v" ] && printf '%s\n' "$v" > "$INVITATION_FILE" ) &&
chmod 0600 "$INVITATION_FILE" &&
[ "$(stat -c %a "$INVITATION_FILE")" = 600 ] &&
echo "OK: invitation file written" || echo "STOP: invitation file not written"
```

Paste this block on its own: the prompt reads the next line you type or paste, so nothing else may follow it in the same paste. `read -s` keeps the value off the screen, and the value is only passed to a shell built-in, so it does not appear in the process list. The file must be a regular file with mode exactly `0600`.

### 6. Install, enroll and activate

These are three separate blocks. Run them in this order, one at a time. Each block first reads the instance `status` and refuses to run unless the previous step completed, then prints only the `phase` and `next_action` fields.

- `install` creates the instance account and installs the programs, unit templates and signed runtime. It does not enable or start a service.
- `enroll` registers the device with the invitation. It does not start a service.
- `activate` enables and starts the supervisor and waits up to about two minutes for local readiness.

On a `STOP` line, do not run the next block. Go to [Exit codes and recovery](#exit-codes-and-recovery).

**6a. Install**

```bash
: "${ADMIN:?administrator from step 4}" && : "${INSTANCE:?instance name}" && : "${PLAN:?plan_id}" &&
STATE=$("$ADMIN" status --instance "$INSTANCE" --plan "$PLAN" |
  python3 -I -c 'import json, sys; s = json.load(sys.stdin); print(s["phase"] + "|" + s["next_action"])' 2>/dev/null ||
  echo unavailable) &&
if [ "${STATE%%|*}" != staged ]; then
  echo "STOP: install not allowed in state $STATE"
elif "$ADMIN" install --instance "$INSTANCE" --plan "$PLAN"; then
  echo "OK: install"
else
  echo "STOP: install exit $?"
fi
```

**6b. Enroll**

```bash
: "${ADMIN:?administrator from step 4}" && : "${INSTANCE:?instance name}" && : "${PLAN:?plan_id}" &&
: "${INVITATION_FILE:?invitation file from step 5}" &&
STATE=$("$ADMIN" status --instance "$INSTANCE" --plan "$PLAN" |
  python3 -I -c 'import json, sys; s = json.load(sys.stdin); print(s["phase"] + "|" + s["next_action"])' 2>/dev/null ||
  echo unavailable) &&
if [ "$STATE" != "prepared|enroll" ]; then
  echo "STOP: enroll not allowed in state $STATE"
elif "$ADMIN" enroll --instance "$INSTANCE" --plan "$PLAN" --token-file "$INVITATION_FILE"; then
  rm -f "$INVITATION_FILE"; echo "OK: enroll; invitation file deleted"
else
  echo "STOP: enroll exit $?"
fi
```

On `OK` the block deletes the invitation file. An invitation is used once; never reuse it on another host. If `enroll` fails, leave the file in the private directory and follow the recovery steps; delete it (`rm -f "$INVITATION_FILE"`) once `status` reports `next_action` `activate`.

**6c. Activate**

```bash
: "${ADMIN:?administrator from step 4}" && : "${INSTANCE:?instance name}" && : "${PLAN:?plan_id}" &&
STATE=$("$ADMIN" status --instance "$INSTANCE" --plan "$PLAN" |
  python3 -I -c 'import json, sys; s = json.load(sys.stdin); print(s["phase"] + "|" + s["next_action"])' 2>/dev/null ||
  echo unavailable) &&
if [ "$STATE" != "prepared|activate" ]; then
  echo "STOP: activate not allowed in state $STATE"
elif "$ADMIN" activate --instance "$INSTANCE" --plan "$PLAN"; then
  echo "OK: activate"
else
  echo "STOP: activate exit $?"
fi
```

`install` publishes the verified `tam-edge-admin` as `/usr/libexec/tam-edge-admin`. Later commands for this instance can use that path instead of `$ADMIN`.

### 7. Check health

Check each unit on its own. `systemctl is-active` with several units reports success when any one of them is active, so it must not be used to check both at once. Only the supervisor unit is enabled; the runtime unit is started by the supervisor and is not checked for enablement.

```bash
: "${INSTANCE:?instance name}" && : "${PLAN:?plan_id}" &&
HEALTHY=yes &&
for unit in "tam-edge-supervisor@$INSTANCE.service" "tam-edge@$INSTANCE.service"; do
  state=$(systemctl is-active "$unit" 2>/dev/null) || true
  echo "$unit: ${state:-unknown}"
  [ "$state" = active ] || HEALTHY=no
done &&
unit="tam-edge-supervisor@$INSTANCE.service" &&
{ state=$(systemctl is-enabled "$unit" 2>/dev/null) || true; } &&
echo "$unit enablement: ${state:-unknown}" &&
{ [ "$state" = enabled ] || HEALTHY=no; } &&
SUMMARY=$(/usr/libexec/tam-edge-admin status --instance "$INSTANCE" --plan "$PLAN" |
  python3 -I -c 'import json, sys; s = json.load(sys.stdin); print(s["phase"], s["local_ready"] is True, s["network_state"], s["next_action"], sep="|")' 2>/dev/null ||
  echo unavailable) &&
echo "admin status (phase|local_ready|network_state|next_action): $SUMMARY" &&
{ [ "${SUMMARY%%|*}" = local_ready ] && [ "$(echo "$SUMMARY" | cut -d'|' -f2)" = True ] || HEALTHY=no; } &&
if [ "$HEALTHY" = yes ]; then echo "OK: instance $INSTANCE locally healthy"; else echo "STOP: instance $INSTANCE not healthy"; fi
```

Healthy means: both units `active`, the supervisor `enabled`, and the admin status `local_ready` with `local_ready` true. `network_state` is always `unverified`: the host cannot see whether the Center accepted it. Treat the installation as complete only after the coordinator confirms that the device is visible and sending heartbeats.

For local diagnosis only, the supervisor status and the service journal are available on the host:

```bash
/usr/libexec/tam-edge-supervisor status --instance "$INSTANCE"
journalctl -u "tam-edge-supervisor@$INSTANCE.service" -u "tam-edge@$INSTANCE.service" --since -15min --no-pager
```

### What to report

Report to the coordinator, through the private channel, only: the instance name, the plan id, the `OK:`/`STOP:` lines, exit codes, and the `phase`, `next_action` and refusal code values printed by the blocks.

Do not paste raw logs, the journal, full status output, `stage.json` or screenshots into a ticket, chat or e-mail. They can contain device and registration identifiers, host names and addresses. If the coordinator asks for more detail, send only the requested lines, through the private channel, after replacing identifiers, host names, addresses and any URL query values with `<redacted>`. Never send the invitation, the invitation file or anything from `/etc/tam-edge` or `/var/lib/tam-edge`.

### Exit codes and recovery

| Exit | Meaning |
|---|---|
| 0 | The requested local action completed. |
| 1 | Usage error or not run as root. Nothing was attempted. |
| 2 | Refused or incomplete. State is preserved; diagnose with `status`. |

After a `STOP` line, a lost connection or an uncertain result, do not run the next block. Instead, one command at a time:

1. Run `"$ADMIN" status --instance "$INSTANCE" --plan "$PLAN"` and read `phase` and `next_action`.
2. If `next_action` is `recover` or `activate or recover`, run `"$ADMIN" recover --instance "$INSTANCE" --plan "$PLAN"`. It continues the same plan; it never resets identity or state.
3. If `phase` is `enrollment_pending`, run `"$ADMIN" enroll --instance "$INSTANCE" --plan "$PLAN"` **without** `--token-file`. The pending attempt resumes with the same key and invitation; supplying a new invitation is refused.
4. If `phase` and `next_action` match what the next block of step 6 requires (`prepared` with `enroll` or `activate`), continue with that block.
5. Otherwise, or for `repair_required`, stop and report as described in [What to report](#what-to-report).

Never stage a new plan, request a new invitation or use another instance name to replace an existing one. A revoked, failed, corrupt or ambiguous state is kept for administrator review; there is no reset command.

Do not treat an exit 2 from `enroll` or `activate` as proof that nothing reached the Center. Always check `status` first.

## Upgrading an existing managed host

### Runtime upgrades

The runtime program (`tam-edge`) is updated by the supervisor itself after the Center assigns a signed release. No technician action is needed on the host. Do not copy programs into `/opt/tam-edge`, edit instance configuration or restart services to force an update. A failed candidate rolls back automatically to the previous verified release.

### Supervisor and administrator upgrades

The supervisor and `tam-edge-admin` are not part of runtime releases. They are upgraded in place, for all instances on the host together, with a new bootstrap descriptor approved by the coordinator. Only do this when the coordinator asks for it and supplies the new script and descriptor pins.

Upgrade commands are available only in administrator builds that support them. If the target `tam-edge-admin` prints its usage text for `supervisor-upgrade-stage`, that build cannot upgrade; stop and report it.

#### Preserve

An in-place upgrade replaces only the two executables. Keep everything else exactly as it is:

- the instance names and their `plan_id` values;
- `/etc/tam-edge/` (instance configuration and publisher keys);
- `/var/lib/tam-edge/` (bootstrap plans, upgrade records, device identity, counters, queues and the runtime spool);
- `/opt/tam-edge/` (verified runtime releases);
- the unit templates in `/etc/systemd/system/` and the instance accounts.

Never run `stage`, `install` or `enroll` for an existing instance, never remove and reinstall, never add systemd drop-ins, and never edit or delete these files by hand. Enrollment is not repeated during an upgrade; the device keeps its identity.

#### Before the upgrade

- Ask the coordinator to hold runtime release assignments for this host during the upgrade window.
- Confirm every instance is healthy (see [Check health](#7-check-health)) and that no runtime update is in progress.
- Leave instances that the operator stopped deliberately as they are. The upgrade restarts only supervisors that are running when it begins.

#### Steps

Use the [command block rules](#how-to-run-the-command-blocks) and [prepare a private working directory](#prepare-a-private-working-directory) as for a fresh installation. Paste one block at a time and continue only after its `OK` line.

1. Set `DOWNLOADER_URL` and `DOWNLOADER_SHA256` to the **new** values from the coordinator and run the block from [step 1](#1-download-and-verify-the-downloader) unchanged. The same rules apply: `curl -q` first, HTTPS-only redirects, the independent script pin, and on any failure the file is deleted and nothing is run.

2. Set `DESCRIPTOR_URL` and `DESCRIPTOR_SHA256` to the new values for this architecture and download only the new bootstrap files; the runtime options are not used. The block checks the script pin again before running it:

```bash
: "${PRIVATE_DIR:?private directory}" &&
: "${DOWNLOADER:?downloader path from step 1}" &&
: "${DOWNLOADER_SHA256:?new independent script pin}" &&
: "${DESCRIPTOR_URL:?new descriptor URL for this architecture}" &&
: "${DESCRIPTOR_SHA256:?new independent descriptor pin for this architecture}" &&
INPUT= &&
if printf '%s  %s\n' "$DOWNLOADER_SHA256" "$DOWNLOADER" | sha256sum -c --strict --quiet - &&
   python3 -I "$DOWNLOADER" --descriptor-url "$DESCRIPTOR_URL" \
     --descriptor-sha256 "$DESCRIPTOR_SHA256" > "$PRIVATE_DIR/download.txt"; then
  cat "$PRIVATE_DIR/download.txt"
  INPUT=$(sed -n 's/^Pinned download directory: //p' "$PRIVATE_DIR/download.txt")
fi &&
if [ -n "$INPUT" ] && [ -x "$INPUT/assets/tam-edge-admin" ]; then
  TARGET_ADMIN=$INPUT/assets/tam-edge-admin; echo "OK: downloaded $INPUT"
else
  INPUT=; TARGET_ADMIN=; echo "STOP: download or verification refused"
fi
```

3. Stage the upgrade with the **new** administrator. Staging verifies the new files and every instance, and changes no service:

```bash
: "${INPUT:?download directory from the previous block}" &&
: "${TARGET_ADMIN:?new administrator from the previous block}" &&
: "${DESCRIPTOR_SHA256:?new independent descriptor pin}" &&
: "${REPOSITORY:?approved owner/repository}" &&
UPGRADE= &&
if "$TARGET_ADMIN" supervisor-upgrade-stage \
     --bootstrap-descriptor "$INPUT/bootstrap-descriptor.json" \
     --descriptor-sha256 "$DESCRIPTOR_SHA256" --bundle-dir "$INPUT/assets" \
     --repository "$REPOSITORY" > "$PRIVATE_DIR/upgrade-stage.json"; then
  UPGRADE=$(python3 -I -c 'import json, sys; print(json.load(sys.stdin)["upgrade_id"])' < "$PRIVATE_DIR/upgrade-stage.json") || UPGRADE=
else
  echo "supervisor-upgrade-stage exit $?"
fi &&
if [ -n "$UPGRADE" ]; then echo "OK: upgrade staged $UPGRADE"; else echo "STOP: upgrade stage refused"; fi
```

Write the `upgrade_id` down. If the shell is closed, set `UPGRADE` and `TARGET_ADMIN` again before continuing.

4. Switch the executables:

```bash
: "${TARGET_ADMIN:?new administrator}" && : "${UPGRADE:?upgrade_id}" &&
if "$TARGET_ADMIN" supervisor-upgrade --upgrade "$UPGRADE"; then
  echo "OK: supervisor-upgrade"
else
  echo "STOP: supervisor-upgrade exit $?"
fi
```

`supervisor-upgrade` stops the running supervisors, proves that no instance state changed, switches the executables, starts the supervisors again and checks readiness. If a supervisor does not become ready, it rolls back automatically and exits 2 with `result: rolled_back`. Exit 0 with phase `verified` means the switch completed locally. `supervisor-upgrade-status --upgrade "$UPGRADE"` shows the record at any time.

5. Repeat the [health check](#7-check-health) for every instance. Report the `OK`/`STOP` lines, the `upgrade_id` and the health results to the coordinator as described in [What to report](#what-to-report), then wait. The coordinator checks in the Center that every instance kept its registration and is sending heartbeats.

6. Only after that confirmation, commit:

```bash
: "${TARGET_ADMIN:?new administrator}" && : "${UPGRADE:?upgrade_id}" &&
if "$TARGET_ADMIN" supervisor-upgrade-commit --upgrade "$UPGRADE"; then
  echo "OK: supervisor-upgrade-commit"
else
  echo "STOP: supervisor-upgrade-commit exit $?"
fi
```

If the coordinator reports a problem instead, return to the previous executables and do **not** commit:

```bash
: "${TARGET_ADMIN:?new administrator}" && : "${UPGRADE:?upgrade_id}" &&
if "$TARGET_ADMIN" supervisor-upgrade-rollback --upgrade "$UPGRADE"; then
  echo "OK: supervisor-upgrade-rollback"
else
  echo "STOP: supervisor-upgrade-rollback exit $?"
fi
```

A committed upgrade cannot be rolled back; a rolled-back upgrade is never committed.

#### If an upgrade command is interrupted

- Rerun the **same** command with the same `upgrade_id`. Each command reloads its record and continues or reports what is already done.
- `supervisor-upgrade-status --upgrade "$UPGRADE"` is read-only and safe at any time.
- A refusal reports a fixed `refusal` code. `busy` means another administrator command is running; wait and rerun.
- `repair_required` is terminal for these commands. Stop, keep every file, and report the `upgrade_id`, `phase`, `next_action` and refusal code to the coordinator as described in [What to report](#what-to-report).
- Do not start or stop units by hand while an upgrade command runs, and do not stage a different descriptor while a record is unresolved.

## Stopping and starting a managed instance

To stop an instance temporarily, stop its supervisor. The runtime unit is bound to it and stops too:

```bash
: "${INSTANCE:?instance name}" && systemctl stop "tam-edge-supervisor@$INSTANCE.service" &&
echo "OK: stopped $INSTANCE" || echo "STOP: stop failed"
```

To start it again later:

```bash
: "${INSTANCE:?instance name}" && systemctl start "tam-edge-supervisor@$INSTANCE.service" &&
echo "OK: started $INSTANCE" || echo "STOP: start failed"
```

After a start, repeat the [health checks](#7-check-health). Stopping keeps identity, counters and queued data; pending heartbeats are sent after the next start. A runtime switch interrupted by a stop is rolled back to the verified previous release when the supervisor starts again.

- Prefer stopping when the supervisor status shows no runtime update in progress.
- Do not kill processes, delete files under `/var/lib/tam-edge` or `/run/tam-edge`, disable SELinux or change ownership or modes to make a service start.
- Do not disable or mask a unit unless the coordinator asks; an enabled unit starts again at boot.
- There is no uninstall command. To decommission a host, contact the coordinator.

## Legacy test client

The earlier test client is a separate manual test tool. It has no managed services, no Center-managed updates and no supervisor. Its pinned installer and documentation are supplied separately by the coordinator.

- Do not pass test-client files or state to `tam-edge-admin stage`.
- Do not run a fresh managed installation with a new invitation on a host whose test client is still enrolled, unless the coordinator explicitly wants a second, separate device.
- Do not stop, delete or copy the test client's state to "migrate" it. Moving an enrolled test client to the managed Agent is a separate adoption procedure that the coordinator supplies and supervises for each host; it is not covered here.

## Stop and report

Stop and report to the coordinator, without retrying or working around it, when:

- a download fails, any pin does not match, or a value was supplied only by the download location;
- a release is unsigned, unapproved or marked as a fixture;
- the downloader, `stage` or an upgrade command refuses;
- `status` reports `repair_required` or an integrity conflict.

Never install a fixture release, bypass a signature failure, replace a published file, or fetch trust automatically from the same download location.
