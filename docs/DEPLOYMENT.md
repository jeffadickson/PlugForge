# PlugForge deployment guide

For administrators rolling PlugForge out to managed Windows 10/11 machines (Intune, SCCM/ConfigMgr, winget, scripts).
Read the *Security model* section of the [README](../README.md) first; this guide only covers installing, configuring and removing.

## What gets installed where

| Location | Content | Who can write |
|---|---|---|
| `%ProgramFiles%\PlugForge\` | `plugforge.exe` and its files (a published, self-contained build) | Administrators only (the default ACL of Program Files) |
| `%ProgramData%\PlugForge\policy.json` | The guardrail policy | Administrators only after `plugforge harden` |
| `%ProgramData%\PlugForge\audit.jsonl` | Tamper-evident audit log (hash chain) | Administrators; standard users can only **append** after `harden` |
| `%ProgramData%\PlugForge\runner\` | Request/response files of the optional no-UAC runner | The user who ran `elevated setup` + administrators |
| Scheduled task `PlugForge Elevated Runner` | Optional, user-scoped no-UAC runner | – |

The program must live in an administrator-only folder: `elevated setup` refuses anything else (it copies itself to
`%ProgramFiles%\PlugForge` when run from a user-writable folder), and the runner re-checks this every time it starts.

## 1. Build or obtain a package

Use the release zip (`PlugForge-<version>-win-x64.zip` + `.sha256`, produced by `.github/workflows/release.yml`) or publish yourself:

```powershell
git submodule update --init                # external/RailwayForge (building it needs the .NET 11 SDK next to .NET 10)
$env:LACQUER_DIR = 'E:\Source\lacquer'     # private repo needed by PlugForge.Tui
dotnet publish src\PlugForge.Cli -c Release -r win-x64 --self-contained -o publish
```
Always compare the zip with its published SHA-256 before distributing it.

## 2. Install (machine-wide)

```powershell
# from an elevated PowerShell
.\scripts\Install-PlugForge.ps1 -SourcePath .\publish -PolicyFile .\policy.json -AddToPath -WhatIf   # preview
.\scripts\Install-PlugForge.ps1 -SourcePath .\publish -PolicyFile .\policy.json -AddToPath
```
The script copies the files, validates and installs the policy (before hardening), runs `plugforge harden --yes`, optionally
registers the runner (`-EnableRunner`), verifies with `plugforge info` / `audit-verify` and logs to
`%ProgramData%\PlugForge\install.log`. Exit code `0` = success, `1` = failure, `2` = bad parameters.

Start from [`policy.sample.json`](policy.sample.json) (every field documented; JSON Schema in
[`policy.schema.json`](policy.schema.json)). For a fleet, typical choices are `"allowSelfSigning": false`, an `allowedDevices` list
of the boards you support, `"allowedDrivers": ["winusb"]`, and `"maxMutationsPerBatch": 1`.

## 3. Intune (Win32 app)

1. Package the folder that contains `publish\`, `scripts\` and your `policy.json` with the Microsoft Win32 Content Prep Tool
   (`IntuneWinAppUtil.exe -c <folder> -s scripts\Install-PlugForge.ps1 -o <out>`).
2. **Install command**
   `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\Install-PlugForge.ps1 -SourcePath .\publish -PolicyFile .\policy.json -AddToPath`
3. **Uninstall command**
   `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\Uninstall-PlugForge.ps1 -RemoveCertificates`
   (add `-RemoveData` only if you do not need the audit log any more).
4. **Install behavior:** System. **Return codes:** 0 = success (the Intune defaults otherwise).
5. **Requirement:** 64-bit Windows 10 1809 or later (ARM64 builds are not produced or tested).
6. **Detection rule:** *Use a custom detection script* → upload `scripts\Detect-PlugForge.ps1`, *Run script as 32-bit process* = **No**,
   *Enforce script signature check* per your tenant policy (sign the scripts with your code-signing certificate if you enforce it).
   It exits 0 with output only if `plugforge.exe` is installed at version ≥ `-MinimumVersion` and `%ProgramData%\PlugForge` is hardened.
   Pass a version by wrapping it, e.g. `Detect-PlugForge.ps1 -MinimumVersion 1.2.0`.

## 4. SCCM / ConfigMgr

Create an **Application** with a *Script Installer* deployment type: same install/uninstall command lines as above (run as
*System*, *whether or not a user is logged on*, *Install for system*) and `Detect-PlugForge.ps1` as the detection method (PowerShell,
*exit code 0 + output* = installed). Alternatively use a **Package** with the install script as a program. The policy file ships
inside the package; to change it later, deploy a new package version (`Install-PlugForge.ps1 -PolicyFile` replaces the file and re-hardens).

## 5. winget

[`winget\PlugForge.yaml`](winget/PlugForge.yaml) is a **template** (placeholders for publisher, URL and hash). After filling it from a
real release, validate with `winget validate`, test with `winget install --manifest`, and submit via `wingetcreate` or a PR to
`microsoft/winget-pkgs`. Install machine-wide so the program sits in an administrator-only folder:

```powershell
winget install <PackageIdentifier> --scope machine      # from an elevated prompt
plugforge harden --yes
```
winget installs only the files; run `harden` (and place `policy.json`) afterwards, e.g. from your configuration management.

## 6. Group Policy / registry (machine policy)

The authoritative policy source is the registry value `HKLM\SOFTWARE\Policies\PlugForge\PolicyJson` (REG_SZ, the JSON from
`docs\policy.sample.json`). Deploy it with the ADMX template in `docs\admx` (copy `PlugForge.admx` to `PolicyDefinitions` and
`en-US\PlugForge.adml` to `PolicyDefinitions\en-US`, then *Computer Configuration > Administrative Templates > System > PlugForge*),
with an Intune custom OMA-URI / PowerShell script, or with `reg add`.

When it exists it **outranks** `%ProgramData%\PlugForge\policy.json`, `PLUGFORGE_POLICY` and `--policy`: local users and agents cannot
weaken it. If the key is writable by non-administrators, or the JSON is invalid, every change is refused (`plugforge policy` says why).
Without a machine policy, `policy.json` in `%ProgramData%\PlugForge` is used, but only when it is administrator-protected (`plugforge harden`);
an elevated process and the runner ignore environment overrides entirely.

Useful hardening fields for managed fleets: `"allowedDrivers": ["winusb"]`, `"allowSelfSigning": false` (then supply pre-signed
catalogs), `"allowDriverPacks": false` or `"pinnedPackHashes": ["<sha256>", ...]` (every libusb0/libusbK binary must match a pinned hash,
checked on the protected staging copy), `"allowedDevices": ["VVVV:PPPP"]`, `"maxMutationsPerBatch": 1`.

## 7. The no-UAC runner

`plugforge elevated setup` registers an on-demand scheduled task. Two modes:

* **Per user** (default): the principal is the administrator who ran setup (`InteractiveToken`, highest available); only that user may start it.
* **SYSTEM** (`plugforge elevated setup --system --allow-user "CORP\alice" --allow-user "CORP\bob"`): the task runs as SYSTEM and exactly the
  listed users may start it (run rights in the task's security descriptor, Modify on the request folder). Use this from Intune/SCCM,
  where setup itself runs as SYSTEM and there is no interactive installer. Nobody is trusted by default.

Both modes: setup first hardens `%ProgramData%\PlugForge`, copies the application to `%ProgramFiles%\PlugForge` if it is not already in an
administrator-only location, and registers a task that starts `cmd.exe` only to clear `DOTNET_STARTUP_HOOKS`, `DOTNET_ROOT`,
`PLUGFORGE_*` and similar variables before running the program. `elevated serve` refuses to run if its exe is user-writable, if any
of those variables survived, or if a request file is not owned by a trusted user.

Anything running as a trusted user can make the changes the policy allows without a prompt. That is the trade-off of a no-UAC path:
keep the policy tight (machine policy above), and do not enable it on shared or high-risk machines. In SYSTEM-context management jobs
you do not need the runner at all: the process is already elevated, so run `plugforge install|replace|restore ...` directly.

## 8. Operating it

```powershell
plugforge policy                  # policy in force and where it came from ("machine policy", "UNTRUSTED ..." = user-writable file: run `plugforge harden --yes`)
plugforge audit-verify            # verifies the hash chain of the audit log
plugforge cert-list               # self-signed certificates PlugForge trusted machine-wide (5-year validity)
plugforge drivers --own           # driver-store packages PlugForge generated
```
**Audit trail.** `%ProgramData%\PlugForge\audit.jsonl` is a hash chain (each entry includes the SHA-256 of the previous one). After `harden`
only administrators (the elevated runner or an elevated CLI) can write it; unprivileged callers record to their own
`%LocalAppData%\PlugForge\audit.jsonl` (flagged `fallback`). Privileged changes are refused if the audit write fails. Every entry is also
mirrored to the **Windows Application event log** (source `PlugForge`, event id 1000, message = the JSON line including its chain hash), so
it can be collected with Windows Event Forwarding or a SIEM agent; the forwarded copy anchors the chain off the machine (an administrator who
rewrites the local file cannot rewrite what was already shipped). The file rotates at 5 MB, 5 files kept.

## 9. Uninstall and clean-up

Removal does not roll devices back; do that first for devices you changed:

```powershell
plugforge restore -v VVVV -p PPPP [-i N]        # per device: removes our packages + the device certificate, rescans (--all-matching if several devices share the id)
plugforge elevated remove                        # scheduled task and request directory (if you enabled the runner)
plugforge cert-cleanup --all --yes               # any remaining PlugForge/libwdi self-signed certificates (only ones with our marker)
.\scripts\Uninstall-PlugForge.ps1 -RemoveCertificates [-RemoveData]
```
`Uninstall-PlugForge.ps1` does the runner, certificate and file removal in the correct order (the program must still exist while it
removes the runner and certificates). Driver-store packages that were never `restore`d stay in the store; list them with
`plugforge drivers --own` and remove with `plugforge driver-remove oemNN.inf --uninstall`.

## Release integrity

`.github\workflows\release.yml` builds win-x64 **and win-arm64**, writes `SHA256SUMS.txt` into each package, and publishes
`PlugForge-<version>-<rid>.zip` with a `.sha256` file. If the repository secrets `SIGNING_CERT_PFX_BASE64` / `SIGNING_CERT_PASSWORD`
exist, exes, DLLs (except Microsoft-signed ones) and scripts are Authenticode-signed with a timestamp; otherwise the release says it is
unsigned. `scripts\Install-PlugForge.ps1 -ManifestPath <SHA256SUMS.txt>` verifies every file before installing and wipes the old install
directory first.

## Known limits

* Windows 10/11 x64 and ARM64 (native build) are the targets. libusbK has no ARM64 driver. An x64 process on ARM64 cannot install drivers
  (the tool refuses with a clear message); the Avalonia GUI is published x64-only.
* libusb-win32 / libusbK kernel drivers are not bundled (`pack-verify` checks a pack; `pinnedPackHashes` pins one). With Secure Boot, HVCI or
  S mode a self-signed catalog cannot satisfy kernel code integrity for third-party kernel drivers (the install result warns and reports problem
  code 52); WinUSB and usbser are unaffected.
* Windows binds a driver per hardware id: installs and restores that would hit several identical devices are refused unless you pass
  `--all-matching`. A per-instance install is not implemented.
* The `.msi` is x64 only; on ARM64 use the zip + `Install-PlugForge.ps1`.

## Event forwarding, retention and fleet detection

* **Forwarding.** `docs\wef\PlugForge-subscription.xml` is a ready source-initiated Windows Event Forwarding subscription for the
  `PlugForge` events (ids 1001-1005, 1000). Azure Monitor Agent / MDE can use the same filter: Application log, provider `PlugForge`.
  Alert on 1003 (failed), 1004 (denied) and 1005 (refused); 1002 is a completed change.
* **Retention.** Keep forwarded events at least as long as your change-management records require. The local `audit.jsonl` rotates at 5 MB
  (5 files); the forwarded copy is the long-term record.
* **Detection and remediation (Intune Proactive Remediations / MDE).** `scripts\Remediate-PlugForge.ps1 -Mode Detect|Remediate` wraps
  `plugforge status`; pin the version, the policy SHA-256 and the release signer with `-ExpectedVersion`, `-ExpectedPolicySha256`,
  `-ExpectedSigner`. `plugforge status` exits 0 when compliant and 21 when not.
* **Restore with an undo.** `plugforge restore ... --backup D:\backup\board1` exports the removed driver packages (`pnputil /export-driver`)
  and the device certificate before deleting them.

## Undoing a restore from a `--backup`

`restore --backup DIR` writes `DIR\oemNN\` (the exported driver package) and `DIR\certificates\<thumbprint>.cer`. To put it back, from an elevated prompt (humans only; refused over MCP/`run_commands`):

```powershell
plugforge restore-backup DIR            # preview
plugforge restore-backup DIR --yes      # re-add the certificates (Root + TrustedPublisher) and every oemNN package
```
The manual equivalent is:

```powershell
certutil -addstore Root                 DIR\certificates\<thumbprint>.cer   # the self-signed catalog needs the cert in Root ...
certutil -addstore TrustedPublisher     DIR\certificates\<thumbprint>.cer   # ... and Trusted Publisher
pnputil /add-driver DIR\oemNN\*.inf /install
```
Without the certificate in Root, Windows rejects the package with `CERT_E_UNTRUSTEDROOT` (0x800B0109). Certificates made by PlugForge/libwdi are
untimestamped: when one expires, re-run `plugforge install` (a fresh package gets a fresh certificate); packages already installed keep working.

## The installer (.msi) and self-update

Each release also has `PlugForge-<version>-win-x64.msi` (GUI + CLI). It is separate from the script install above; use one or the other on a machine.

| | `Install-PlugForge.ps1` (zip) | `.msi` |
|---|---|---|
| Folder | `%ProgramFiles%\PlugForge` | `%ProgramFiles%\PlugForge.App` (programs in `current\`) |
| Contents | CLI, scripts, docs (x64 and ARM64) | GUI + CLI (x64) |
| Hardening, policy, PATH, runner | done by the script | not done: run `plugforge harden --yes`, deploy the policy yourself |
| Updates | run the script with the new package | `plugforge update --yes`, *Tools > Check for updates*, or the new `.msi` |

- **Silent install / removal:** `msiexec /i PlugForge-<version>-win-x64.msi /qn` and `msiexec /x ... /qn`. Detection: `Detect-PlugForge.ps1 -InstallDir "$env:ProgramFiles\PlugForge.App\current"`.
- **Central rollout:** set `"allowSelfUpdate": false` in the machine policy, so only your management tool changes the version.
- **How an update runs:** the elevated process downloads the package into `%ProgramFiles%\PlugForge.App\packages`, checks its size and SHA-256 and starts `Update.exe`,
  which waits for PlugForge to close and swaps the `current` folder (putting the old one back if that fails). It is refused while another PlugForge runs.
  The command itself returns before the swap; a script that captures its output gets it when the swap is done.
  The audit log records `update` as started, failed or handed-over; Velopack's own log is in `%LocalAppData%\velopack`.
- **The repository must be public.** Installed copies ask GitHub anonymously; the address is built in by the release workflow (`PlugForgeUpdateSource`).

## Upgrade and rollback

- **Upgrade:** `scripts\Install-PlugForge.ps1 -ManifestPath <new package>\SHA256SUMS.txt` replaces `%ProgramFiles%\PlugForge` in place after verifying every file against the shipped manifest (and, with `-RequireSignature`, every Authenticode signature). Run `plugforge elevated setup` again afterwards only if the scheduled task points at a different path; the audit log, policy and per-user runner folders in `%ProgramData%\PlugForge` are preserved.
- **Verify:** `plugforge status --expect-version <new> --expect-signer <thumbprint>` exits 0 when the machine is compliant and 21 otherwise; `--json` lists each failed check in `data.failures`.
- **Rollback:** keep the previous package; run its installer the same way. Installed drivers are untouched by an upgrade or rollback. To undo a driver swap itself, use `restore --backup DIR` beforehand and the "Undoing a restore" steps above.
- **Removal:** `scripts\Uninstall-PlugForge.ps1` removes the program and the scheduled task; certificates created for drivers remain until `plugforge cert-cleanup --all --yes`.

## `status` triage table

`plugforge status` exits 21 when the machine is not compliant; `--json` lists every failed check in `data.failures[]` as `{check, message}`.

| `check` | Meaning | Fix |
|---|---|---|
| `policy-untrusted` | The guardrail policy comes from a location a standard user can change (or the file is invalid), so PlugForge runs read-only | Deploy the policy via the machine registry policy (ADMX) or an admin-only `%ProgramData%\PlugForge\policy.json`; re-run `plugforge harden --yes` |
| `not-hardened` | `%ProgramData%\PlugForge` is not admin-only (audit log could be edited) | `plugforge harden --yes` (the Intune remediation script does this) |
| `audit-unreadable` | The audit log could not be read, so nothing is known about it (after `harden` only administrators can read it) | Run `plugforge status` elevated or as SYSTEM |
| `runner-unknown`, `runner-users-unknown`, `certificates-unknown`, `signer-unknown` | That check could not be made; the message says why. "Unknown" is never reported as compliant | Fix the cause in the message, usually by running elevated |
| `audit-broken` | The audit hash chain does not verify (an entry was edited, removed or reordered) | Treat as a security event: compare with the forwarded Application-log copies (event source `PlugForge`), then archive the log and start a fresh one |
| `version` | Installed version differs from `--expect-version` | Re-run `scripts\Install-PlugForge.ps1` with the current package |
| `policy-hash` | Effective policy differs from `--expect-policy-sha256` | Re-deploy the policy; get the reference hash from `plugforge status --json` on a good machine |
| `signer` | `plugforge.exe` is unsigned or signed by a different certificate than `--expect-signer` | Re-install from a signed release; check the package with `-RequireSignature` |
| `runner-broad-users` | The no-UAC runner is set up for a broad group (Everyone, Users, Authenticated Users, Domain Users) | Re-run `plugforge elevated setup` naming specific `--allow-user` accounts; `status --json` lists them in `data.runnerUsers` |
| `cert-expiring` | With `--min-cert-days N`: a PlugForge/libwdi certificate expires within N days (they are untimestamped; expiry breaks `restore-backup` and re-trust) | `plugforge install` for that device, then `plugforge cert-cleanup --thumbprint X --yes` for the old certificate |

Human-only commands (`trust-cert`, `harden`, `cert-cleanup`, `restore-backup`) are refused over MCP, `run_commands` **and** the elevated runner: they must be run from an elevated terminal.
`restore-backup` only accepts a folder whose manifest hash was recorded in this machine's audit log by `restore --backup`, and installs from an admin-only copy of it.

### Backup integrity: what it does and does not promise

- `restore --backup DIR` needs `DIR` to be empty or absent, builds the backup in an administrator-only staging folder, writes `backup-manifest.json` (SHA-256 of every file) there and records the manifest's hash in the protected audit log before copying it to `DIR`.
- `restore-backup DIR --yes` requires the audit folder to be administrator-only (run `plugforge harden --yes` first), copies `DIR` to staging, verifies the copy against the audit-anchored manifest and installs only from that copy. If a driver add fails it deletes the packages it added and the certificates it trusted; anything it cannot remove is reported (and its certificates stay, so the package remains valid).
- This defends against a **non-administrator** altering the backup folder or the manifest. An administrator can rewrite both the audit log and the folder; for that threat, forward the Application-log events (see `docs\wef`).
- Certificates made by PlugForge/libwdi are untimestamped: if the saved certificate has expired, the re-add can fail; run `plugforge install` for the device instead.

## MCP: human approval instead of a model-set flag

An MCP client that supports **elicitation** is asked to show the user a prompt ("PlugForge wants to change this computer: ...") before every system-changing tool call and every confirmed command inside `run_commands`; nothing runs unless the user ticks *Approve*. Declining, ignoring or timing out (2 minutes) means "not executed". Previews and read-only tools never prompt.
A client that cannot show the prompt gets previews only whenever `mcpRequireApproval` is true, which is also the default (unset) when the MCP server runs elevated or the no-UAC runner is installed; set it to `false` explicitly to let such a client self-confirm with the `confirm` argument. Typed MCP tools cannot choose a driver pack, and signing an extracted package needs the same approval.

## JSON output conveniences

`list`, `export` and `tree` JSON envelopes carry a top-level `count` (devices, or tree roots) next to `data`.

### Pack executables

libusb-win32's filter mode runs the pack's `install-filter.exe` with administrator rights. PlugForge copies it to an administrator-only staging folder when elevated, hashes **that copy**, and runs it only if its SHA-256 is listed in `pinnedPackHashes` (or `allowUnpinnedPackExecutables` is true; default false). Use `pack-import` to obtain the pack and `pack-verify` to read the hashes to pin.

### Lifecycle test in CI

`.github/workflows/upgrade-test.yml` installs 1.0.0, upgrades to 1.1.0, rolls back and uninstalls on a clean `windows-latest` runner, asserting `plugforge status` (exit 0, hardened, audit chain intact, exit 21 on a wrong version) at every step. Release assets of an unsigned build are named `*-UNSIGNED.zip`.
