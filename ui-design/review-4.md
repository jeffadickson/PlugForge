# PlugForge UI review, round 4 (states)

Reviewed `ui-design/v5/`: `state-denied-dark`, `state-error-dark`, `state-success-dark`, `state-busy-dark`, `state-empty-dark`, `state-filter-dark`, `state-log-dark`, `state-focus-dark` (all 1000x680 @2x, elevated, Advanced on) and `elevated-light` (Advanced off). Coordinates are logical px. Note: the filenames in the brief (`state-denied.png` etc.) have a `-dark` suffix on disk.

## Scores

| Axis | R3 | R4 | Note |
|---|---|---|---|
| Visual design | 8.5 | **8.5** | Banner family (danger/success/warning), chips, summary line and log glyphs are consistent. Held back by the black search field and the gray "slab" on the title while busy. |
| Usability | 8.0 | **8.0** | Denied is correctly disabled and the reason is shown. But the busy primary looks disabled rather than in progress, filtering throws away the selected device, and the right-hand empty copy is wrong when there are no devices. |
| Polish | 7.5 | **7.5** | New states added jank: banners resize the footer and crop the cards behind it, there are mixed button casings, and several placeholders and disabled styles are the stock Fluent ones. |

## State by state

| State | Primary button | Verdict |
|---|---|---|
| Denied | `Replace Driver`, disabled (correct), Extract still enabled (correct) | Good structure. Disabled label is almost unreadable (about #6A6A6A on #343434, 2.4:1), body copy starts lowercase ("device 0403:6010 uses..."), no next step. Footer grows to about 170 px and crops the WCID card mid-row with no fade. |
| Error | `Install Driver`, enabled (right for a retry) | Banner is plain: no title, no actions, raw HRESULT in prose. Log auto-open takes 150 px and pushes the second row of driver cards out of view, so the user sees the error twice (banner, log) and loses the picker. |
| Success | `Install Driver`, enabled | Banner is clean. But the screen is internally inconsistent: row chip still says "No driver", Current driver still "(none)", primary still "Install Driver". If that is the real post-install state (not just a mock) it is a bug: it must show WinUSB and "Reinstall driver". |
| Busy | `Installing WinUSB...`, **greyed, static download icon** | Wrong: reads as disabled, not in progress. Only the 2 px bar (mid-sweep at x=0 to 397) shows activity. Also: title field shows a gray filled slab, Device menu is still enabled, status bar icon is the neutral info glyph, not a spinner. |
| Empty | none | Good structure. Right pane says "Select a device / Pick a device on the left" when there is nothing to pick. Status "No device found." differs from "No USB devices found". |
| Filter, no match | none | Good copy ("0 of 6", query in mono). "Clear filter" is plain white text (does not look clickable). The selected device was dropped, so the detail pane empties. |
| Log open | normal | Works. Cards are sliced mid-element by the footer; log text sits at x=8, off the 16 px page margin. |
| Focus | focus ring visible | Good: 2 px white inset ring, readable on the accent fill, reads clearly in dark. Light-theme and other controls unverified. |

## Prioritized fixes (8)

### 1. Busy primary: show progress, not "disabled"
Currently `Installing WinUSB...` uses the disabled style (fill `#343434`, dim text). Change to: keep `PfAccent` fill at 100% (dark `#4DA3F0`, light `#0F6CBD`), text `PfAccentTextOn`, replace the download glyph with a 16 px spinner (270 degree arc, stroke 2, `PfAccentTextOn`, 900 ms linear rotation), label "Installing WinUSB…". Block interaction with `IsHitTestVisible="False"` plus `Focusable="False"`, not `IsEnabled="False"` (which applies the gray style). Also while busy: disable the `Device` menu button (it is enabled in the shot, so Restore/Disable can be started mid-install), dim list and cards to 60% opacity and non-interactive, show a 14 px spinner instead of the info glyph in the status bar, and make the command-bar busy bar 3 px tall.

### 2. Title field turns into a gray slab when disabled
In the busy shot the name field (x=465..670, y=83..118) shows the stock Fluent disabled fill (about `#4A4A4A`) with dim text. Use `IsReadOnly="True"` while busy, or restyle `TextBox.inline:disabled`: `Background="Transparent"`, `BorderBrush="Transparent"`, `Foreground=PfTextSecondary`, pencil hidden.

### 3. Banners must not resize the layout or crop the cards
Denied (about 70 px banner), error (about 54 px) and success (44 px) banners all push the scroll area up so the driver cards or WCID row are cut off with no hint, and auto-opening the log adds 150 px more.
- Result banners (success and error) become an overlay anchored above the footer: `Margin="16,0,16,12"`, `BoxShadow 0 8 24 0 #80000000` (dark) / `0 8 24 0 #24000000` (light), slide-up 8 px + fade 200 ms, success auto-dismisses after 6 s, error persists with a 24 px dismiss X. Policy-denied stays in-flow (it is a persistent state) but animate its height.
- Do not auto-open the log when the error banner is visible and the window is shorter than 760 px; give the error banner a tertiary "Show log" button instead. Log default height 150 stays.
- Add the 16 px fade above the footer (`PfBgSurface` to transparent, `IsHitTestVisible=False`) whenever the scroller is not at the bottom, so any cropping is clearly scrolling.

### 4. Banner copy and structure
Give every banner a title (14/20 semibold) plus body (14/20 regular, same fg), 12 px padding, and actions on the right (secondary 32 px buttons):
- **Denied:** title "Blocked by guardrail policy" (keep), body "Device 0403:6010 uses the protected driver FTDIBUS. Replacing it could lock you out of the device or lose data." Capitalize, split into two sentences, set the VID:PID and driver name in mono 13 px. No action.
- **Error:** title "Installation failed", body "Access denied. The driver store refused the package." with `0x80070005` in a mono chip; actions: `Show log`, `Try again` (the primary already retries, so `Show log` only). Map known HRESULTs to a hint line (e.g. 0x80070005: "Run PlugForge as administrator and check that no security software is blocking the driver store.").
- **Success:** title "WinUSB installed", body "Generic Dev Board now uses WinUSB." Action: `Show log`.
- Banner `MinHeight 44` (denied/error with title and body: 64).

### 5. Search and filter field
- The field is a near-black inset (`#101010`) with a heavy `#858585` stroke, darker than the window (`#1B1B1B`). Use fill `PfBgSurface` (`#252525` dark, `#FFFFFF` light), 1 px `PfBorderCardStrong` (`#4A4A4A` / `#CFCFCF`), focus = 2 px `PfAccent` bottom edge (not a full white outline).
- Placeholder is far too dim (looks about `#6A6A6A` in dark, about `#9A9A9A` on white in light, below 4.5:1). Bind `PfTextPlaceholder` (`#9A9A9A` dark, `#707070` light).
- Add a clear (X) glyph in `InnerRightContent` when text is non-empty (16 px, 32x32 hit target), and Esc clears.
- The funnel icon in the "Devices 6" header looks like it filters the text field below it. Move the scope toggles (Show all / Hide hubs) into a trailing 32x32 "sliders" icon button inside the search field, delete the separate header row, and put the count in the placeholder ("Filter 6 devices") or a trailing caption. Saves 44 px of list height.
- Do not clear `SelectedDevice` when the filter excludes it; keep the detail pane showing it, and just remove the row from the list.
- "Clear filter" becomes a secondary 32 px button (or `PfAccent` text with underline on hover).

### 6. Empty-state copy and consistency
- Right pane when `Devices.Count == 0`: replace "Select a device" with "Connect a USB device to get started" plus a three-step hint (1 Pick a device, 2 Choose a driver, 3 Install; 24 px numbered circles, caption text). Keep "Select a device" only when devices exist but none is selected.
- Same tile treatment on both sides (72 px circle tile `PfOverlayHover`, 32 px glyph); the right pane currently has a bare glyph.
- Unify copy: status bar "No USB devices found." (currently "No device found."), left title "No USB devices found".
- If `ListAll` is already on, hide "Show all devices" (it would do nothing) and make "Rescan" the secondary button.

### 7. Casing, disabled legibility, protected drivers
- Buttons use mixed case: "Install Driver", "Replace Driver" vs "Extract driver files...". Use sentence case everywhere ("Install driver", "Replace driver", "Reinstall driver", "Installing WinUSB…"), and the real ellipsis character in labels.
- Disabled primary: dark `#7F7F7F` on `#2E2E2E`; light `#8A8A8A` on `#E8E8E8`, keep the glyph. It must stay readable because it explains what is blocked.
- Add a 12 px lock glyph inside the driver chip for protected drivers (FTDIBUS in the list row), so the denial is predictable before selection (spec 5.1).
- After a successful install the row chip, Current driver and primary label must update (WinUSB, "Reinstall driver"). Verify in the real flow; the success screenshot shows stale values.

### 8. Small alignment and accessibility items
- Log rows start at x=8 (timestamps); body margin is 16. Set the log list padding to `16,4`.
- Log header: add `Copy` (subtle, next to `Clear`) and the splitter (4 px, min 120, max 50%).
- Focus ring on the primary is good in dark. Add a 1 px inner `#0B0B0B` line inside the white ring so the indicator holds 3:1 against the accent fill (white versus `#4DA3F0` is only 2.7:1), and screenshot Tab-focus on a list row, a driver card, the search field and the toggle in both themes.
- Footer height varies 74, 98, 170 across states; once item 3 lands, keep the footer at a constant 74 px (note + buttons).
