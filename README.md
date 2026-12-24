# PlugForge

A .NET 10 port of **Zadig / libwdi** (https://github.com/pbatard/libwdi): the tool that installs WinUSB, libusb-win32,
libusbK and USB-serial drivers for USB devices on Windows. Everything Zadig does is available as a **command line**,
**JSON commands**, an **MCP server** (for agents), a **terminal UI** (built on [Lacquer](https://github.com/jeffadickson/lacquer))
and an **Avalonia desktop app**.

| Project | What it is |
|---|---|
| `src/PlugForge.Core` | The port: SetupAPI device enumeration, INF/CAT generation, catalog + self-signing, installation, guardrail policy, tamper-evident audit log, JSON command runner, no-UAC runner |
| `src/PlugForge.Cli` | `plugforge` command line (System.CommandLine) |
| `src/PlugForge.Mcp` | MCP server tools (`plugforge mcp`, stdio) |
| `src/PlugForge.Tui` | `plugforge tui` – Lacquer terminal UI |
| `src/PlugForge.Gui` | Avalonia GUI (Zadig-style window) |
| `external/RailwayForge` | Git submodule: the `Result` types and the analyzer that makes ignoring one a build error |
| `tests/PlugForge.Tests` | xUnit + CsCheck tests |
| `docs/`, `scripts/` | Deployment guide, policy sample + JSON Schema, winget template, Intune/SCCM install, uninstall and detection scripts |

## Commands

Every Zadig function is one command (CLI, `run` JSON, MCP tool and TUI key all use the same implementation):

| Zadig function | CLI | JSON `command` | MCP tool | TUI |
|---|---|---|---|---|
| Device list (+ Options ▸ List All) | `list [--all] [--hubs]` | `list` | `list_usb_devices` | ↑↓, `A` |
| Vendor name lookup | `vendor <vid>` | `vendor` | `get_vendor_name` | – |
| Install Driver | `install -v 1209 -p 0001 -t winusb` | `install` | `install_driver` | `I` |
| Replace Driver | `replace -v 0403 -p 6010 -i 0 -t libusbk` | `replace` | `replace_driver` | `P` |
| Reinstall Driver | `reinstall -v 0403 -p 6010 -i 0` | `reinstall` | `reinstall_driver` | `N` |
| Extract Files | `extract -v … -p … -o DIR` (alias `prepare`) | `extract` / `prepare` | `extract_driver` | `E` |
| Install certificate (wdi-simple `--cert`) | `trust-cert FILE --yes` (`--dry-run` previews) | `trust-cert` (humans only) | – (by design) | – |
| Environment / elevation / Secure Boot / HVCI | `info` | `info` | `get_environment` | title bar |
| Restore default driver (undo Replace) | `restore -v … -p … [-i N]` | `restore` | `restore_default_driver` | `U` |
| Enable / disable / restart a device | `enable` / `disable` / `restart` | same names | `set_device_state` | `B` |
| Remove a device node | `remove-device` (blocked by default policy) | `remove-device` | `set_device_state` | – |
| Driver store list (pnputil / DriverStore Explorer) | `drivers [--own] [--class USB]` | `drivers` | `list_driver_packages` | – |
| Delete a driver package | `driver-remove oemNN.inf [--uninstall]` | `driver-remove` | `remove_driver_package` | – |
| USB hub/device tree | `tree` | `tree` | `get_usb_tree` | `T` |
| Export device list | `export --format csv\|json [--all] [-o FILE]` | `export` | `export_devices` | – |
| INF wizard (any hardware id, no install) | `inf --hardware-id VID_..&PID_..&REV_.. -o DIR` | `inf` | `generate_inf` | – |
| Verify a libusb0/libusbK driver pack | `pack-verify DIR` | `pack-verify` | – | – |
| Import a downloaded libusb0/libusbK `.zip`/`.7z` as a pack (offline, SHA-256 mandatory) | `pack-import ARCHIVE(.zip|.7z) --sha256 HASH --out DIR` | `pack-import` (humans only) | – | – |
| Undo a `restore --backup` | `restore-backup DIR [--yes]` | `restore-backup` (humans only) | – | – |
| Self-signed certificates we trusted | `cert-list` / `cert-cleanup (--thumbprint X \| --all) --yes` | `cert-list` / `cert-cleanup` (cleanup: humans only) | – | – |
| Verify the audit log | `audit-verify [FILE]` | `audit-verify` | – | – |
| Lock down policy + audit directory | `harden --yes` | `harden` (humans only) | – | – |
| Presets / zadig.ini | `--preset FILE`, `--ini FILE` | `preset` | – | – |
| WCID detection | shown in `list`, `tree`, `export` | `wcid` field | `wcid` field | tree |
| Update PlugForge itself (installer copies) | `update [--yes]` | `update` (looks; installing: humans only) | `check_plugforge_update` (looks only) | – |
| Check for a new Zadig release | `check-updates` | `check-updates` | `check_updates` | – |
| Guardrail policy | `policy` | `policy` | `get_policy` | policy line |
| JSON commands | `run FILE\|-\|-c JSON` | – | `run_commands` | – |
| Fleet compliance (exit 0 / 21) | `status [--expect-version V --expect-policy-sha256 H --expect-signer T]` | `status` | – | – |
| Restore with an undo | `restore ... --backup DIR` | `restore` + `backup` | `restore_default_driver` | – |
| No-UAC elevated runner | `elevated setup\|remove\|status\|run` | – | automatic | automatic |
| Agent server / TUI | `mcp` / `tui` | – | – | – |
| Exit-code table, shell completion | `exit-codes`, `completion powershell` | – | – | – |

Common options: `--device <instance id>` **or** `--vid/--pid[/--iid|--mi]` (plus `--serial` to pick one of several identical
devices), `--name`, `--manufacturer`, `--type|--driver winusb|libusb0|libusbk|cdc|user`, `--wcid`, `--guid`, `--no-cat`,
`--no-sign`, `--driver-pack DIR`, `--external INF`, `--filter`, `--dry-run`, `--json`, `--log-level`, `--log-file`, `--policy`,
`--ini`. `install`/`replace`/`reinstall`/`extract` accept all of them; `inf` accepts only the ones that apply to writing an INF;
the device commands (`restore`, `enable`, …) take just the device selectors and `--dry-run`.

`--json` goes after the command (`plugforge list --json`) and is only offered where there is structured output (not on `tui`,
`mcp`, `completion`, `run`). Argument names in JSON commands are the CLI names in camelCase (`noCat`, `driverPack`), and
`no-cat` / `no_cat` / the CLI aliases (`iid`, `type`) are accepted too; unknown arguments are rejected, never ignored.

### Output contract

* **stdout** carries results only: a table / text, or with `--json` one envelope
  `{ "success": true, "errorCode": 0, "message": "...", "data": ... }` (on failure `"error": "NeedsAdmin"` and a negative
  `errorCode` are added; the field is omitted on success).
* **stderr** carries logs and error lines (`error (NeedsAdmin): ...`). `plugforge … --json | ConvertFrom-Json` always works.
* Usage mistakes print one line plus a hint (and a "Did you mean …?" for mistyped commands) to stderr and exit `2`.

### Exit codes

`0` is success; otherwise the exit code is the absolute value of the libwdi error code. The `errorCode` in `--json` output is the
signed libwdi code (for example `-20` ⇒ exit code `20`). `plugforge exit-codes [--json]` prints the same table.

| Code | Name | Meaning |
|---:|---|---|
| 0 | Success | Success |
| 1 | Io | Input/output error |
| 2 | InvalidParam | Invalid parameter (also: command-line usage error) |
| 3 | Access | Access denied (insufficient permissions) |
| 4 | NoDevice | No such device (it may have been disconnected) |
| 5 | NotFound | Entity (file, device, package) not found |
| 6 | Busy | Resource busy, or API call already running |
| 7 | Timeout | Operation timed out |
| 8 | Overflow | Overflow |
| 9 | PendingInstallation | Another installation is pending |
| 10 | Interrupted | System call interrupted |
| 11 | Resource | Could not acquire resource |
| 12 | NotSupported | Not supported on this platform / Windows version / driver |
| 13 | Exists | Entity already exists |
| 14 | UserCancel | Cancelled by user (also: confirmation missing, e.g. no `--yes`) |
| 15 | NeedsAdmin | Needs administrator rights (use an elevated prompt or `elevated setup`) |
| 16 | Wow64 | 32-bit installer on 64-bit Windows |
| 17 | InfSyntax | Bad INF syntax |
| 18 | CatMissing | Missing catalog (.cat) file |
| 19 | Unsigned | System policy prevents installing unsigned drivers |
| 20 | PolicyDenied | Refused by the PlugForge guardrail policy |
| 21 | NotCompliant | `plugforge status`: the machine does not meet the compliance requirements |
| 99 | Other | Other error (run with `--log-level Debug`) |


### Tab completion

```powershell
plugforge completion powershell | Out-String | Invoke-Expression      # or add that line to $PROFILE
```
Completes commands, options (including aliases) and the values of `--type/--driver`, `--format` and `--log-level`; the candidates
come from the real command tree (`plugforge __complete`), so they cannot drift from the actual options.

### JSON commands

```json
{"commands":[
  {"command":"list","all":true},
  {"command":"replace","vid":"0403","pid":"6010","mi":"0","driver":"winusb","dryRun":true}
],"stopOnError":true}
```
A single object or an array also work; `{"command":"help"}` lists everything. Over MCP (`run_commands`) system-changing
commands only run with `"confirm": true`.

## Walkthroughs

### Swap one FTDI FT2232 interface to WinUSB (and back)

An FT2232 JTAG probe is a composite device: interface 0 is the MPSSE channel (what OpenOCD wants), interface 1 is usually the
serial port you want to keep.

```powershell
plugforge list --all                                  # find 0403:6010 interfaces: MI_00 and MI_01 (+ the "Composite Parent", which is protected)
plugforge replace -v 0403 -p 6010 -i 0 -t winusb --dry-run     # preview; leave out --dry-run to do it
plugforge replace -v 0403 -p 6010 -i 0 -t winusb
plugforge list --all --json | ConvertFrom-Json | % data | ? vidPid -like '0403:6010/*'   # interface 0 now: WinUSB
```
Every install publishes a new `oemNN.inf`. To go back to the stock FTDI driver:

```powershell
plugforge restore -v 0403 -p 6010 -i 0 --dry-run      # shows the packages and certificate it will remove
plugforge restore -v 0403 -p 6010 -i 0                # removes ours (bound + older ones for this hardware id), rescans
```
`restore` only deletes packages PlugForge/libwdi generated, never the vendor's. `install` verifies afterwards which driver
Windows really bound (`verified` / `boundDriver` in the result) and warns if a better-matching vendor package won.

### Composite devices (MI)

Composite devices show one row per interface (`VID:PID/MI`) plus a "Composite Parent" (`usbccgp`). The parent is protected by
the policy; install on the interfaces. If you give VID/PID without `--iid` and several interfaces match, the command refuses and
lists them. With `--iid` the hardware id is `VID_xxxx&PID_xxxx&MI_xx`.

### Several identical boards

Windows binds a driver by hardware id, so **one install applies to every connected device with the same id**. The dry run tells
you how many are connected. To act on one board, the tools refuse to guess:

```powershell
plugforge list --all --json | ConvertFrom-Json | % data | ? vidPid -eq '1209:0001' | select serial, location, deviceId
plugforge restart --serial A50285BI            # serial (or the port-derived id when the device has none)
plugforge disable --device 'USB\VID_1209&PID_0001\A50285BI'
```
Without `--serial/--device`, an ambiguous `VID:PID` gives an error listing every candidate with its serial and location.

### Which driver do my tools expect?

| Tool | Driver |
|---|---|
| OpenOCD, libusb-1.0 based tools, pyusb | **WinUSB** (or libusbK) |
| sigrok / PulseView, dfu-util, most SDR tools | **WinUSB** |
| libusb-win32 0.1 based legacy tools | libusb-win32 (`libusb0`, needs a driver pack) |
| Vendor tools with their own driver (FTDI D2XX/VCP, ST-Link, J-Link utility, …) | **leave it alone** (or `restore`) |
| Anything that needs a COM port | `cdc` (usbser) for CDC-ACM firmware, else the vendor driver |

### libusbK / libusb-win32 driver packs

WinUSB and `cdc` use Microsoft's in-box drivers. libusb-win32 and libusbK need their own kernel binaries, which PlugForge does
**not** bundle: download the official release and arrange it as `x86\`, `amd64\`, `arm64\` folders, then

```powershell
plugforge pack-verify C:\packs\libusbk            # is the pack complete for this CPU? prints SHA-256 per file to compare with the release
plugforge replace -v 0403 -p 6010 -i 0 -t libusbk --driver-pack C:\packs\libusbk --dry-run
```
`--dry-run` validates the pack exactly like a real run. libusbK has no ARM64 build.

**Secure Boot / Memory Integrity (HVCI) caveat:** a self-signed catalog cannot satisfy kernel code integrity for a third-party
`.sys`. With Secure Boot, HVCI or S mode on, libusb0/libusbK may fail with problem code 52 (`0xC0000428`) unless the package is
properly signed or test-signing is enabled. `info` shows the state and installs warn about it. WinUSB and `cdc` are unaffected.

### PowerShell cookbook

```powershell
# parse results (stdout is JSON only; logs go to stderr)
$r = plugforge list --all --json | ConvertFrom-Json
if (-not $r.success) { throw $r.message }
$r.data | ? driver -eq 'WinUSB' | ft vidPid, description, serial

# act on every WinUSB board of one product, one at a time (each call is its own change)
foreach ($d in $r.data | ? vidPid -eq '1209:0001') {
    plugforge restart --device $d.deviceId
    if ($LASTEXITCODE -ne 0) { Write-Warning "failed ($LASTEXITCODE) for $($d.serial)" }
}

# batch JSON from a here-string; read-only commands are unlimited, system changes are limited per batch by the policy
@'
[{"command":"info"},{"command":"drivers","own":true},{"command":"install","vid":"1209","pid":"0001","dryRun":true}]
'@ | plugforge run - | ConvertFrom-Json | % results

# exit codes
plugforge replace -v 413C -p 2107 --dry-run; $LASTEXITCODE         # 20: PolicyDenied (keyboard driver is protected)
plugforge exit-codes --json | ConvertFrom-Json | % data | % codes
```


### Example: an FTDI dual-channel chip (real output, dry runs)

Interface 0 of an FT2232 already carries a WinUSB package made by Zadig; interface 1 keeps the vendor driver. Nothing below changes the system.

```text
> plugforge list --all
VID:PID      Driver         Version          Serial/Location                                        Description
0403:6010/01 FTDIBUS        2.12.36.20       PCIROOT(0)#PCI(1400)#USBROOT(0)#USB(9)#USB(2)#USBMI(1) JTAG Debugger (Interface 1)
0403:6010/00 WinUSB         6.1.7600.16385   PCIROOT(0)#PCI(1400)#USBROOT(0)#USB(9)#USB(2)#USBMI(0) JTAG Debugger (Interface 0)

> plugforge replace -v 0403 -p 6010 -i 0 --driver winusb --dry-run
[dry run] replace WinUsb for "JTAG Debugger (Interface 0)" (0403:6010/00; current driver: WinUSB; connected)

> plugforge restore -v 0403 -p 6010 -i 0 --dry-run
[dry run] restore default driver for "JTAG Debugger (Interface 0)" (0403:6010/00): remove oem69.inf, oem67.inf (provider libwdi), the self-signed certificate for it, and rescan (tip: add --backup DIR to export the packages and certificates first so this can be undone)

> plugforge replace -v 0403 -p 6010 --location "USB(2)" --dry-run
error (PolicyDenied): Denied by guardrail policy: 0403:6010 "JTAG Debugger (Composite Parent)" at PCIROOT(0)#PCI(1400)#USBROOT(0)#USB(9)#USB(2) is the composite PARENT, which is protected; pick one of its interfaces with --mi N (see `list --all`)
```

Interface 1 (the vendor FTDI driver) is never touched unless you name it with `-i 1`.
## Running without clicking UAC

Installing drivers needs administrator rights. To let scripts and agents do it unattended:

```powershell
# once, from an elevated prompt (registers an on-demand "highest privileges" scheduled task for you)
plugforge elevated setup
# from then on, from any normal prompt / MCP server - no UAC prompt:
plugforge replace -v 0403 -p 6010 -i 0 -t winusb
plugforge elevated run -c '{"command":"install","vid":"1209","pid":"0001"}'
```
`install`/`replace`/`reinstall`/`restore`/device and driver-store changes (and the MCP/TUI equivalents) detect that they are not
elevated and hand the request to the task. `plugforge elevated remove` undoes it. See the security model below for what `setup`
does to keep this safe.

## Security model

PlugForge changes drivers, certificate stores and the driver store, so the trust boundary is explicit:

* **`setup` installs a protected copy.** The scheduled task runs the program with the highest privileges, so `elevated setup`
  refuses an exe in a user-writable folder and copies the application to `%ProgramFiles%\PlugForge`; it registers that copy only if
  the exe and every folder above it are administrator-only. The task scrubs `DOTNET_STARTUP_HOOKS`, `DOTNET_ROOT` and similar
  environment variables, and the server refuses to run if any survive.
* **`harden` protects policy and audit.** `plugforge harden --yes` (also run by `setup`) makes `%ProgramData%\PlugForge`
  administrator-owned; users can read `policy.json` and only *append* to `audit.jsonl`. An elevated process (and the runner)
  ignores a `policy.json` that non-administrators could edit (all changes are then refused), and the runner ignores
  `PLUGFORGE_POLICY` / `PLUGFORGE_AUDIT` / `--policy`.
* **Request channel.** Requests travel through `%ProgramData%\PlugForge\runner`; the elevated side accepts only files owned by
  the user who ran `setup` (or an administrator), with strict ids, size limits and no links.
* **Agents are restricted.** Over MCP / `run_commands`, `trust-cert`, `harden` and `cert-cleanup` are refused, `external` (INF
  template) and `certSubject` cannot be passed, every system change needs `"confirm": true`, and a batch may contain at most
  `maxMutationsPerBatch` changes. Hardware-supplied names are untrusted data, not instructions.
* **Inputs are validated** before any file is written: INF names, GUIDs, hardware ids, certificate subjects and driver-pack
  contents (bounded, no links); device names cannot inject INF sections; output paths under Windows, Program Files or
  `%ProgramData%\PlugForge` are refused.
* **Tamper-evident audit.** Every request, denial and outcome is appended to `%ProgramData%\PlugForge\audit.jsonl` as a hash chain
  (each entry carries the SHA-256 of the previous one, plus user, SID, elevation, thumbprints). `plugforge audit-verify` detects
  edited, removed or reordered entries; the file rotates at 5 MB. A privileged change is refused if the audit log cannot be written.
* **Certificate lifecycle.** Signing a catalog creates a self-signed code-signing certificate valid for **5 years**, trusts it in the
  machine Root and Trusted Publisher stores, signs, then destroys the private key (if that fails the certificate is removed
  again). `plugforge cert-list` shows what we trusted; `cert-cleanup --all --yes` removes it (only certificates that carry our
  marker are ever removed), and `restore` removes the one made for that device. Use `--no-sign` (or `allowSelfSigning: false`)
  if you do not want machine-wide trust changes at all.

## Guardrail policy

Applied to every system-changing operation regardless of front end (and shown in the TUI/GUI). Defaults refuse replacing the
drivers of keyboards/mice/HID, hubs/composite parents, storage and Bluetooth, refuse removing vendor driver packages, device
removal and external INF templates, and limit a JSON batch to one change.
Override with a JSON file (`--policy`, `PLUGFORGE_POLICY`, or `%ProgramData%\PlugForge\policy.json`); a broken policy file fails
closed. See [`docs/policy.sample.json`](docs/policy.sample.json) and [`docs/policy.schema.json`](docs/policy.schema.json).

```jsonc
{
  "readOnly": false,
  "allowedDrivers": ["winusb"],          // empty = any
  "blockedDevices": ["8086:*"],          // VVVV:PPPP or VVVV:*
  "allowedDevices": [],                  // non-empty = allow-list only
  "allowSelfSigning": true,              // machine-wide Root/TrustedPublisher cert for the generated catalog
  "allowTrustCertificate": false,
  "allowDriverPacks": true,
  "pinnedPackHashes": [],               // non-empty = every libusb0/libusbK binary must match one of these SHA-256 values (checked on the protected staging copy)
  "allowExternalInf": false,             // external INF template (a hostile INF would run under our trusted certificate)
  "allowDeviceControl": true,            // enable / disable / restart
  "allowDeviceRemoval": false,           // remove-device
  "allowDriverPackageRemoval": true,     // driver-remove, restore
  "allowRemoveAnyDriverPackage": false,  // false = only packages PlugForge/libwdi generated
  "allowNetwork": true,                  // check-updates and update (anonymous requests to GitHub)
  "allowSelfUpdate": true,               // `update --yes` may replace PlugForge with a newer release
  "maxMutationsPerBatch": 1,
  "protectedServices": ["HidUsb", "kbdhid", "usbhub3"]   // replaces the default list
}
```
Commands and agents cannot relax the policy. `plugforge policy` shows the policy in force and where it came from.

## Debug logging

`--log-level Debug` prints to stderr; `--log-file run.log` (or `PLUGFORGE_LOG_FILE`) additionally writes a full Debug log to a
file at any console level. The installer also tails `setupapi.dev.log` during installs and returns the lines on failure.

## Differences from libwdi

* Windows 10+ only. WinUSB and USB-serial are in-box, so the WDK co-installers are gone; the WinUSB INF is generated without them.
* No separate installer helper/pipe: the calling process must be elevated (or use the runner above).
* libusb-win32 / libusbK kernel drivers are **not** bundled. Pass `--driver-pack DIR` containing `x86\ amd64\ arm64\` with
  `libusb0.sys/.dll` or `libusbK.sys/.dll` (from the official libusb-win32 / libusbK releases); `pack-verify` checks it. To get a pack from a release you downloaded yourself, `pack-import ARCHIVE.zip --sha256 <hash published by the vendor> --out DIR` verifies the hash *before* extracting anything (path traversal, links and non-driver files are refused). Both `.zip` and `.7z` (what libusbK releases ship as) are accepted.
* Certificates are created with the BCL (`CertificateRequest`); the private key is destroyed right after signing, as in libwdi.
* Added beyond Zadig: restore-default, device enable/disable/restart, driver-store list/remove, USB tree, export, INF wizard, presets/`zadig.ini`, update check, serial/location selection, certificate and audit tooling. Not ported: the update *installer* and the Zadig licence/about dialogs.
* The no-UAC runner runs as the installing user, or as SYSTEM for an explicit `--allow-user` list (`elevated setup --system`); see [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md).
* Windows binds drivers per hardware id: an install/restore that would hit several identical devices needs `--all-matching`; `--serial` / `--location` / `--device` select one device for read-only and per-device commands. A per-instance install is not implemented.

## Installing and updating

The `.msi` on the releases page installs the GUI and the command line for all users in `%ProgramFiles%\PlugForge.App` (x64). It does not change
the PATH: the command line is `%ProgramFiles%\PlugForge.App\current\plugforge.exe`.

```powershell
plugforge update            # is there a newer version?
plugforge update --yes      # download, verify and install it (elevated prompt)
```
In the GUI: *Tools > Check for updates*. PlugForge closes, the updater replaces it, and the old version is put back if that fails. PlugForge never
looks for updates or installs them on its own.

* The download comes over HTTPS from this project's GitHub releases and must match the size and SHA-256 in the release feed. That feed is in the same
  release, so this protects against a damaged download, not against someone who can publish releases.
* A copy in Program Files is only updated by an elevated process, so the download stays in a folder only administrators can change.
* Agents and the no-UAC runner can look for an update but not install one. `allowSelfUpdate: false` in the policy turns installing off for everyone.
* A copy from the release zip does not update itself: use `scripts/Install-PlugForge.ps1`.

## Deployment

[`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md): Program Files install, `harden`, policy in ProgramData, Intune Win32 app
(`scripts/Install-PlugForge.ps1`, `Uninstall-PlugForge.ps1`, `Detect-PlugForge.ps1`), SCCM, a winget manifest template
(`docs/winget/PlugForge.yaml`) and a release workflow (`.github/workflows/release.yml`).

## Building

Needs the .NET 10 and .NET 11 SDKs (RailwayForge is built with the latter; PlugForge itself targets .NET 10).

```powershell
git submodule update --init                # external/RailwayForge
$env:LACQUER_DIR = 'E:\Source\lacquer'     # git clone https://github.com/jeffadickson/lacquer (needed by PlugForge.Tui)
$env:PLUGFORGE_ARTIFACTS = 'E:\Artifacts\PlugForge'   # optional: put bin/obj elsewhere
dotnet build PlugForge.slnx
dotnet test tests/PlugForge.Tests
```

### Errors are values

Every operation that can fail returns `Result<T, WdiFailure>` (or `Result<WdiFailure>` when there is no value), from
[RailwayForge](https://github.com/jeffadickson/RailwayForge). Nothing throws for an expected failure, and an ignored result does not compile (RF0001).

* Code that throws (files, registry, certificate stores, processes) is called through `Attempt.Get` / `Attempt.Do`; that is the only place exceptions become values.
* The caller decides: return the failure, use `OrFallback(value, logger)`, or `Tolerate(logger, warnings)` when the main work is done and the user should be told.
* A check that could not be made is never reported as passed: unreadable means refused, or listed as a problem.

## Licence

PlugForge is a derivative of libwdi (LGPL-3.0-or-later) and Zadig (GPL-3.0-or-later), © Pete Batard. The combined work is
distributed under the **GNU GPL v3** (see `LICENSE`). The usb.ids vendor table is from http://www.linux-usb.org/usb.ids.
