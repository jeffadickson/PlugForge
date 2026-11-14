# PlugForge UI Spec v1

Target: Avalonia 12, FluentTheme, compiled bindings, CommunityToolkit.Mvvm. Follows the system theme (ThemeVariant.Default). Reference baseline: `ui-design/baseline/main-{dark,light}.png`.

## 1. Critique of the current UI

The current window is a Zadig-style form: a stack of label/value rows (Device, Name, USB ID, Driver) where read-only data (VID, PID, MI, current driver) sits in white text boxes that look editable, so nothing communicates what to act on. The device is hidden inside a ComboBox, so you can't scan all devices, and the one-line `Description` carries no VID:PID, driver state or WCID info. The current to target relationship is a ComboBox plus a green emoji-style arrow glyph, and the four drivers are given no explanation. Hierarchy is flat: the Install button is a floating gray rectangle (disabled-looking even when enabled in the screenshots), centered between a checkbox and a text-only verdict, with equal weight to "Extract driver files...". The policy verdict is a bare green/red line with no icon or container, so it is easy to miss. The admin banner is a hard-coded `#FFF3CD` that ignores dark mode (its button text is invisible in the dark screenshot: light button on pale yellow) and uses a full-bleed bar. The log has ~35 px between lines, wasting half the window on 4 lines, and there is no severity styling. A menu bar hides 17 commands in two menus, three of which are really list filters. Spacing is arbitrary (8/12 mixed), there is no radius or elevation system, and the status line and busy bar are afterthoughts.

## 2. Principles

- **Select, choose, commit.** The screen reads left to right: device (list) to driver (cards) to one accent button. Nothing else competes with that button.
- **Show state, don't make users read for it.** Current driver, WCID, disabled, no-driver and policy verdict are chips/icons with text, visible in the list without opening anything.
- **Safe by default, loud when blocked.** Denied and admin-required states are real banners with a reason; allowed is a quiet one-liner.
- **Quiet chrome, mono for identifiers.** Neutral surfaces, one accent, Cascadia Mono for VID:PID/driver versions/log. Dense but never cramped (4 px grid).
- **Everything reachable by keyboard, nothing hidden twice.** Menu items become labeled command-bar groups; accelerators survive.

## 3. Layout

### 3.1 Regions (top to bottom)
1. System title bar (keep native; "PlugForge"). Optional later: Mica + extended client area.
2. **Command bar** 48 px: `Rescan` | `Device v` | `Tools v` ........ `Advanced [switch]`. 2 px indeterminate busy bar on its bottom edge (visible only while `IsBusy`).
3. **Admin banner** (only `NeedsElevation`): 44 px, 16 px side margin, 8 px bottom margin.
4. **Body** (16 px side margins, 12 px gutter): left **Device list** pane (320 px, min 248), right **Install card** (fills).
5. **Log drawer**: collapsed 32 px / expanded 200 px (splitter-resizable 120 px to 50% height).
6. **Status bar** 28 px.

Hierarchy of actions: **1 primary** (Install/Replace/Reinstall, accent, bottom-right of the install card). **Secondary** (standard buttons): Extract driver files..., Browse..., Relaunch as administrator. **Tertiary** (subtle/ghost): everything in the command bar, Clear log, icon buttons.

### 3.2 Wireframe, 1000x680 (client area), demo data

```
+--------------------------------------------------------------------------------------------------+
| (system title bar 32)  PlugForge                                                       -   []   X |
+--------------------------------------------------------------------------------------------------+
| [@ Rescan]  [Device v]  [Tools v]                                       Advanced  (o----)       |  48
|==================================================================================================|  2px busy bar
|  +--------------------------------------------------------------------------------------------+  |
|  | (shield) Installing drivers requires administrator rights.       [Relaunch as administrator]|  |  44
|  +--------------------------------------------------------------------------------------------+  |
|  Devices  6                          [filter v]  | +------------------------------------------+|
|  +--------------------------------+              | |  [usb]  Generic Dev Board        (pencil)||
|  | [search] Filter devices        |  32          | |  [48 ]  [1209:0001 (copy)] Generic        ||
|  +--------------------------------+              | |                     [WCID][No driver]     ||
|  | [u] FT2232H Dual USB-UART/F... |  56          | |                                          ||
|  |     0403:6010 MI 00   [WinUSB] |              | |  Driver change                           ||
|  | [u] FT2232H Dual USB-UART/F... |              | |  [ (none) ]  ->  [ WinUSB ]              ||
|  |     0403:6010 MI 01   [FTDIBUS]|              | |                                          ||
|  |#[u] Generic Dev Board          | <- selected  | |  Target driver                           ||
|  |#    1209:0001      [No driver] |              | |  +-------------------+ +--------------+ ||
|  | [u] RP2 Boot                   |              | |  |(*) WinUSB        v| | ( ) libusb-  | ||
|  |     2E8A:0003         [WinUSB] |              | |  |  Generic MS driver| |  win32       | ||
|  | [u] STM32 BOOTLOADER           |              | |  +-------------------+ +--------------+ ||
|  |     0483:DF11        [libusbK] |              | |  +-------------------+ +--------------+ ||
|  | [u] Pixel 8 (ADB Interface)    |              | |  | ( ) libusbK       | | ( ) USB      | ||
|  |     18D1:4EE7         [WinUSB] |              | |  |                   | |  Serial (CDC)| ||
|  +--------------------------------+              | |  +-------------------+ +--------------+ ||
|                                                  | |  Advanced (AdvancedMode only)            ||
|                                                  | |  [ Use WCID driver               (o--) ] ||
|                                                  | |------------------------------------------||
|                                                  | | (shield-ok) Allowed: WinUSB, self-signing||
|                                                  | |        [Extract driver files...] [Install driver]|
|                                                  | +------------------------------------------+|
+--------------------------------------------------------------------------------------------------+
| > Log   08:41:09  Policy: allowed (WinUSB, self-signing permitted).                 [Clear]  32 |
+--------------------------------------------------------------------------------------------------+
| (check) 6 devices found.                                                    [shield] Standard user|  28
+--------------------------------------------------------------------------------------------------+
```

Metrics: left pane x=16..336 (320), gutter 12, install card x=348..984 (636). Card inner padding 24; picker cards (636-48-8)/2 = **290** wide. Vertical budget at 680: 48 + 52 (banner) + body + 32 + 28; body is 520 px and fits header 76 + strip 64 + picker 188 + advanced 72 + footer 72 + section gaps.

Removed from the old UI: the Device ComboBox (replaced by the list), read-only VID/PID/MI/Driver TextBoxes (replaced by chips + the Driver change strip), the standalone "Name" row (name becomes an inline-editable title, see 5.2).

### 3.3 Narrow behavior (min 720x520)
Breakpoint **width < 900** (`:narrow` class; use Avalonia container queries on the root if available in 12, otherwise set the class from `Window.Bounds` in code-behind).

```
+--------------------------------------------------------------------+
| [@] [Device v] [Tools v]                       Advanced (o----)    |  Rescan label hidden (icon only, tooltip)
|====================================================================|
| (shield) Admin required to install drivers...                      |
|          Browse and extract still work.   [Relaunch as administrator]|  wraps to 2 lines, button on 2nd row right
| Devices 6 [filter]   | [usb] Generic Dev Board               (pen) |
| [search ... ]        | [1209:0001] Generic     [WCID][No driver]   |
| +------------------+ | Driver change  (none) -> WinUSB             |
| |[u] FT2232H D...  | | Target driver                               |
| |    0403:6010 MI0 | | (*) WinUSB   Generic Microsoft driver...    |  1 column, 52 px cards;
| |#[u] Generic Dev..| | ( ) libusb-win32  Legacy libusb 0.1 API...  |  description 1 line ellipsis,
| |...               | | ( ) libusbK       Fast, WinUSB-compatible...|  selected card shows 2 lines
| +------------------+ | ( ) USB Serial (CDC)  Virtual COM port...   |
|   248 px             | ------------------------------------------- |
|                      |  (ok) Allowed        [Install driver]       |  Extract moves to its own row above in Advanced
+--------------------------------------------------------------------+
| > Log  last line...                                           [Clear]|  always collapsed at < 600 px height
| (check) 6 devices found.                           Standard user   |
+--------------------------------------------------------------------+
```
- Left pane 248 px (row loses the vendor-free line 2 chips: show only the driver chip; WCID/disabled move to the row tooltip and to the icon-tile corner dot).
- Install card content scrolls (`ScrollViewer`, vertical auto); header + footer stay pinned (footer is outside the scroller).
- At height < 600 the log cannot be expanded beyond 120 px and starts collapsed.

## 4. Design tokens

Resource key prefix `Pf`. Put in `App.axaml` under `ResourceDictionary.ThemeDictionaries` (`Light`, `Dark`); expose brushes, not colors, to controls. Colors listed as `#RRGGBB` or `#AARRGGBB`. Contrast notes are measured against the paired background.

### 4.1 Color

| Token | Light | Dark | Use |
|---|---|---|---|
| bg.window | #F3F3F3 | #1B1B1B | Window, left pane, command bar, status bar |
| bg.surface | #FFFFFF | #252525 | Install card, driver cards, inputs, banners base |
| bg.surface-alt | #FAFAFA | #2B2B2B | Card footer, log header, table stripes |
| bg.log | #FBFBFB | #171717 | Log body |
| border.card | #E0E0E0 | #363636 | Card/pane/divider strokes (decorative) |
| border.divider | #E6E6E6 | #303030 | Hairlines 1 px |
| border.control | #8A8A8A | #858585 | Text box, checkbox, unselected radio card edge (>= 3:1) |
| overlay.hover | #0F000000 | #14FFFFFF | Subtle button/list-row hover |
| overlay.pressed | #1A000000 | #0DFFFFFF | Pressed |
| text.primary | #1A1A1A | #F5F5F5 | 14.8:1 / 13.2:1 |
| text.secondary | #5A5A5A | #B5B5B5 | 6.2:1 / 7.4:1 (even on bg.window) |
| text.tertiary | #6B6B6B | #9C9C9C | Timestamps, hints. 4.8:1 / 5.6:1 |
| text.disabled | #A0A0A0 | #6A6A6A | Exempt from contrast, never used for info |
| text.placeholder | #707070 | #9A9A9A | >= 4.5:1 |
| accent | #0F6CBD | #4DA3F0 | Primary fill, selection bar, links, radio check |
| accent.hover | #115EA3 | #6BB3F3 | |
| accent.pressed | #0F548C | #3A8FDD | |
| accent.text-on | #FFFFFF | #0B0B0B | 5.4:1 / 7.3:1. NOTE dark uses dark text: white fails (2.7:1) |
| accent.subtle (selection) | #E3EEF9 | #2A4158 | Selected row / selected driver card fill |
| accent.subtle-hover | #D6E7F6 | #30496A | |
| btn.fill / hover / pressed | #FFFFFF / #F5F5F5 / #EBEBEB | #323232 / #3A3A3A / #2C2C2C | Standard button |
| btn.border | #D1D1D1 | #454545 | Standard button (label carries meaning) |
| btn.disabled-fill | #E8E8E8 | #343434 | Disabled primary/standard |
| success.fg / icon | #0B6A0B / #107C10 | #6CCB5F / #6CCB5F | 4.7:1+ on tint |
| success.bg / border | #DFF6DD / #B9E3B5 | #1B3320 / #2D5A33 | |
| warning.fg / icon | #7A4A00 / #9D5D00 | #FCD35A / #FCD35A | 6.8:1 / 9:1 |
| warning.bg / border | #FFF4CE / #F0D98A | #3A2F10 / #6B5420 | |
| danger.fg / icon | #A4262C / #C42B1C | #FF99A4 / #FF99A4 | 6.1:1 / 6.6:1 |
| danger.bg / border | #FDE7E9 / #F3B6BB | #442726 / #7A3A3F | |
| chip.neutral bg / fg | #EDEDED / #3B3B3B | #333333 / #D8D8D8 | Driver name chip, "Disabled" chip |
| chip.accent bg / fg | #DCEBF8 / #0B5A9E | #23405E / #8CC4F7 | WCID chip (5.8:1+) |
| focus.ring | #1A1A1A | #FFFFFF | 2 px, 2 px offset gap; >= 3:1 on every surface and on accent |

Log level colors: info = text.primary, warn = warning.fg, error = danger.fg, timestamp = text.tertiary.

### 4.2 Shape, spacing, elevation
- **Radii:** 4 (controls, chips, inputs, icon buttons), 8 (cards, driver cards, list rows, banners, panes), 12 (dialogs/flyouts), 999 (busy dot, toggle knob).
- **Spacing scale:** 2, 4, 8, 12, 16, 24 (window margin 16, card padding 24 / 16 narrow, gutter 12, intra-control 8, label-to-control 4).
- **Strokes:** 1 px everywhere; selected driver card 2 px (compensate padding by 1 px to avoid jump); focus ring 2 px.
- **Elevation (Avalonia BoxShadow):**
  - E0: none (window bg, list).
  - E1 (install card, light only): `0 1 2 0 #12000000`; dark: none, border only.
  - E2 (menus, flyouts, tooltips): light `0 8 24 0 #24000000, 0 0 1 0 #2E000000`; dark `0 8 24 0 #80000000`. Menus also get border.card.
  - Buttons/cards never shadow on hover (use fill change).

### 4.3 Typography
Families: UI = `Segoe UI Variable Text, Segoe UI, sans-serif`; title = `Segoe UI Variable Display, Segoe UI Variable Text, Segoe UI`; mono = `Cascadia Mono, Consolas, monospace`.

| Style | Size/line | Weight | Used for |
|---|---|---|---|
| Title | 20/28 | 600 | Device name in detail header |
| Subtitle | 14/20 | 600 | Section labels ("Driver change", "Target driver"), driver card name, device row name |
| Body | 14/20 | 400 | Buttons, banners, inputs, descriptions |
| Caption | 12/16 | 400 | Meta, descriptions in cards, status bar, list header |
| Chip | 12/16 | 600 | Chips |
| Mono-ID | 13/18 | 400 | VID:PID in header, current driver string |
| Mono-small | 12/16 | 400 | VID:PID in list rows |
| Mono-log | 12/18 | 400 | Log lines |

No text below 12 px. Primary button text is 14/20 600.

## 5. Components

### 5.1 Device list item (`ListBox`, left pane)
- Pane header (36 px): `Devices` in Caption 12/16 600 text.secondary + count caption; right: filter icon button (32x32) opening a flyout with two checkable items bound to `ListAll` ("Show all devices", Header text for `IgnoreHubs` inverted in UI: "Hide hubs and composite parents"; keep the VM property, bind the toggle with its existing semantics). Below: filter text box 32 px high (placeholder "Filter devices", Ctrl+L). Filter requires a new `FilterText` + filtered view; skippable in phase 1.
- Row: height **56**, margin `0,2`, padding `12,8`, radius 8, 8 px column gap.
  - Col 0: icon tile 32x32, radius 8, fill overlay.hover color, 16 px usb glyph text.secondary. If WCID or disabled (narrow mode), 8 px dot at tile's bottom-right.
  - Col 1: line 1 Subtitle name (ellipsis, text.primary; text.secondary if disabled device). Line 2 Mono-small `0403:6010` + (composite) ` MI 01`, text.secondary.
  - Col 2 (right-aligned on line 2, vertically centered on the row when only one chip): chips, max 2: the **driver chip** (neutral; text = `Driver`; "No driver" uses warning chip with 12 px alert glyph; unsupported/protected driver neutral with lock glyph), then **WCID** (accent chip) when `HasWcid`; a **Disabled** device dims the row to 70% and adds a "Disabled" neutral chip in place of the WCID chip.
- States: hover = overlay.hover; pressed = overlay.pressed; **selected** = accent.subtle fill + 3x16 accent pill at left edge x=0 vertically centered (radius 2); selected+hover = accent.subtle-hover; focus = ring, offset 2 around the row. Single tab stop; Up/Down moves selection (selection follows focus).
- Automation name: "Generic Dev Board, 1209 colon 0001, no driver".

### 5.2 Detail header (install card top)
- 48x48 icon tile (radius 8, overlay.hover fill, 24 px glyph), 16 px gap, then:
  - **Name**: Title style inline `TextBox` (bound to `DeviceName`, `IsEnabled=CanOperate`), transparent, no border; hover shows border.card, focus shows 2 px accent bottom edge; trailing 16 px pencil glyph (tertiary). Tooltip "Display name used in the installed driver. F2 to edit." Height 36, padding 4,0.
  - Row under the name (8 px gap, 24 px high): **ID chip** (mono, `1209:0001`, neutral, trailing 12 px copy glyph; click copies `1209:0001`, announces "Copied"), optional **MI chip** (`MI 01`), vendor name (Body, text.secondary; `(Undefined Vendor)` stays as is, text.tertiary italic off, no italics), state chips **WCID** and **Disabled** (`HasWcid`, `IsDisabledDevice`).
- Bottom spacing to the next section 20 px.

### 5.3 Driver change strip
Section label "Driver change" (Subtitle) 8 px above a 48 px row (no outer card): `[Current pill] -> [Target pill]`.
- Current pill: radius 8, bg.surface-alt, 1 px border.card, padding 12,0, height 48. Content: Caption "Current" text.tertiary, line below Mono-ID `FTDIBUS 2.12.36` or `(none)` text.secondary (text.tertiary when none).
- Arrow: 16 px chevron-right glyph, text.secondary, 12 px margin (replaces the green arrow).
- Target pill: same shape but accent.subtle fill, 1 px accent border; Caption "Will install"; Body semibold `WinUSB`.
- Both pills flex equally (min 140). When Current = target family, target caption reads "Will reinstall".

### 5.4 Driver picker (`ItemsControl` of `RadioButton`s, `GroupName=driver`, bound to `DriverChoices`/`SelectedDriver`)
Section label "Target driver". 2-column UniformGrid, 8 px gaps; 1 column when `:narrow`.
- Card: min height **80** (narrow 52), padding 16 (narrow 12,8), radius 8, bg.surface, 1 px border.control (unselected).
- Content: row 1 Subtitle name; row 2 Caption description text.secondary, max 2 lines (narrow: 1 line, selected card shows 2). Right-top: 20 px check-circle (accent) visible only when selected.
- Optional tag chip bottom-left of text for "Pack required" on libusb0/libusbK (warning chip, 12 px). Add `Description`, `RequiresPack` to `DriverChoice` (name stays).
- Descriptions (exact copy):
  - WinUSB: "Microsoft's generic driver. Best for libusb 1.x, WinUSB API and WebUSB devices."
  - libusb-win32: "Legacy libusb 0.1 API for older tools. Needs a driver pack."
  - libusbK: "Fast, WinUSB-compatible API with extra features. Needs a driver pack."
  - USB Serial (CDC): "Virtual COM port via Microsoft usbser.sys, for CDC-ACM devices."
- States: hover fill overlay.hover on top of surface; pressed overlay.pressed; **selected** = accent.subtle fill + **2 px accent border** + check glyph (never color alone); focus = ring (offset 2, radius 10). Arrow keys move within the group; Space selects. Disabled while busy (50% opacity).
- Sort order and default unchanged (WinUSB first).

### 5.5 Conditional option rows
- **Driver pack row** (shown when `NeedsPack`, regardless of Advanced because it is required input): label Caption "Driver pack folder", then TextBox (32 px) + `Browse...` standard button (80 px), 8 px gap. Hint Caption text.secondary: "Folder with x86\, amd64\, arm64\ containing libusb0.sys / libusbK.sys". Empty and required: TextBox gets danger-colored bottom edge and hint turns danger.fg ("Choose a driver pack to continue"); Install stays disabled by the VM if applicable.
- **Advanced section** (`AdvancedMode`): label "Advanced" Subtitle; one row card (bg.surface, border.card, radius 8, padding 16,12, min height 56): left text block "Use WCID driver" Body + Caption "For devices that advertise Microsoft Compatible IDs." (the old checkbox), right `ToggleSwitch` (OnContent/OffContent empty, label via automation name). Section fades/slides in 8 px, 200 ms.

### 5.6 Buttons
- **Primary** (Install/Replace/Reinstall): height **40**, min width 176, padding 20,0, radius 4, fill accent / hover / pressed, text accent.text-on 14/20 600. Left glyph 16 px (download-arrow; shield overlay when `NeedsElevation`). Disabled: btn.disabled-fill + text.disabled. Focus ring.
- **Secondary**: height 32 (footer variant 40 to align with primary), padding 12,0, radius 4, btn.fill/hover/pressed, 1 px btn.border, Body 14/20 400.
- **Tertiary / subtle**: height 32, padding 8,0 (icon-only 32x32), transparent, hover/pressed overlays, Body text. Icon 16 px with 8 px gap to label.
- Command bar dropdown buttons have trailing 12 px chevron-down.

### 5.7 Policy verdict
Lives in the install card footer (bg.surface-alt, 1 px top border.card, padding 16,12).
- **Allowed**: no banner. Left cluster in the action row: 16 px shield-check (success.icon) + Caption `PolicyText` text.secondary, single line, ellipsis, full text in tooltip and automation HelpText. Reads "Allowed by guardrail policy: WinUSB, self-signing permitted" (keep VM text as-is, prefix only if VM doesn't already include "Policy").
- **Denied**: banner row above the actions: radius 8, danger.bg, 1 px danger.border, padding 12, 20 px shield-x glyph (danger.icon), Subtitle "Blocked by guardrail policy" (danger.fg) + Body `PolicyText` (danger.fg, wraps). Primary is disabled; its tooltip is the same reason. Banner appears with slide-down 8 px + fade, 200 ms.

### 5.8 Administrator banner
Under the command bar, margin `16,0,16,8`, radius 8, warning.bg, 1 px warning.border, padding `12,8`, min height 44. Left: 20 px shield glyph (warning.icon), 12 px gap, text Body warning.fg (wraps): "Installing drivers requires administrator rights. You can still browse devices and extract files." Right: secondary button "Relaunch as administrator" (use standard btn tokens so it works in both themes; fixes the invisible-button bug). No dismiss (state, not notice). Narrow: text wraps and the button drops to its own row, right-aligned. If installing truly cannot proceed unelevated (the VM mentions a no-UAC runner), confirm with the engineer; if it cannot, swap the primary to "Relaunch as administrator" and hide Install.

### 5.9 Status bar
28 px, bg.window, 1 px top border.divider, padding `16,0`. Left: 16 px state glyph (neutral dot / spinner when busy / check success / alert danger) + `StatusText` Caption text.secondary (Live region polite). Right: **elevation badge**: Caption with 14 px shield glyph; elevated: success.fg "Administrator"; else text.secondary "Standard user". Busy is shown by the 2 px bar under the command bar and the spinner glyph, not by a status-bar ProgressBar.

### 5.10 Log panel (collapsible drawer)
- Collapsed (default, 32 px): bg.surface-alt, 1 px top border.divider. Chevron-right + "Log" Caption 600, last line in Mono-small text.secondary (ellipsis), right-aligned `Clear` subtle button (24 px high) and, if there are unseen warn/error lines, an 8 px dot (warning/danger). Click or Ctrl+J toggles.
- Expanded: 200 px (persist height), 4 px `GridSplitter` above (min 120, max 50% of window). Body bg.log, padding `8,4`. `ListBox` rows height 18, no row padding or hover; columns: timestamp 64 px Mono-log text.tertiary, 8 px gap, message Mono-log (wrapping), color by level (needs `LogEntry{Time,Level,Message}` instead of plain strings; until then, color lines starting with "Denied"/"Installation failed" as danger). Auto-scroll to end unless the user scrolled up. Text selectable; Ctrl+A / Ctrl+C copy.
- **Auto-expand on error** once per error, never auto-collapse.

### 5.11 Empty states
- **No devices** (list empty): centered in the left pane: 48 px usb glyph in a 72 px circle tile (overlay.hover), Subtitle "No USB devices found", Caption text.secondary (max 240 px wide): "Connect a device, or show all devices to include ones PlugForge can't replace.", buttons stacked 8 px: secondary "Show all devices" (sets `ListAll`), subtle "Rescan". Right card: centered glyph + "Select a device" + Caption "Pick a device on the left to choose a driver."; all content hidden, footer disabled.
- **Filter no match**: only "No devices match 'xyz'" Caption centered, with "Clear filter" link.
- **Scanning first time**: 3 skeleton rows (56 px, overlay.hover fill, radius 8, opacity pulse 1.0 to 0.5, 900 ms) in the list.

### 5.12 Busy state
`IsBusy`: 2 px indeterminate bar at the command bar's bottom edge (accent, track transparent); command bar buttons, list and picker `IsEnabled=false` with a 150 ms delay (avoid flashing during quick rescans); primary shows 16 px spinner + "Installing WinUSB..." (accent fill stays full opacity, disabled interaction only). Status text per existing messages. Cursor: arrow (no wait cursor).

### 5.13 Result and error state
- **Result InfoBar** inside the footer, above the action row (same geometry as the denied banner): success (success.bg/border, check-circle, "Driver installed successfully." + subtle "View log"), failure (danger tokens, "Installation failed: {reason}" wraps up to 3 lines + "View log" expands the drawer). Needs `ResultKind` (None/Success/Error) and `ResultMessage` on the VM; cleared on device or driver change. Role: live region assertive on error, polite on success.
- **Enumeration failure**: danger InfoBar at the top of the left pane (radius 8, Caption) with "Rescan" link.
- **Denied** = 5.7. **Not elevated** = 5.8.

## 6. Menus: command bar replaces the menu bar

Delete the `Menu`. Command bar 48 px, padding `12,0`, 4 px between items, all subtle buttons (32 px high):

| Control | Content | Notes |
|---|---|---|
| `Rescan` (F5) | Icon + label (icon only < 900 px) | `RefreshCommand` |
| `Device v` | MenuFlyout acting on the selected device; disabled with no selection | **Restore default driver...** (`RestoreCommand`), separator, **Enable device...**, **Disable device...**, **Restart device...** (hide Enable when enabled, Disable when disabled if the VM exposes state; otherwise keep all three) |
| `Tools v` | MenuFlyout | **Driver Store...**, **USB Tree...**, separator, **Export device list...**, separator, **Load preset...**, **Load zadig.ini...**, separator, **Check for updates** |
| (spacer) | | |
| `Advanced` + ToggleSwitch | right-aligned, label Body text.secondary | `AdvancedMode`; it changes layout (reveals Advanced section + Extract button) so it earns a visible control |

Moved elsewhere (they were in Options):
- *List All Devices* and *Ignore Hubs or Composite Parents* move to the **filter flyout in the device list header** (they filter that list; label the second "Hide hubs and composite parents").
- *Clear Log* moves to the log drawer header.
- *Extract driver files...* becomes a secondary button in the install footer (Advanced only).

Accelerators: keep `_Tools`/`_Device` access keys (Alt+T / Alt+D); F5 Rescan; Ctrl+Enter Install; Ctrl+L focus filter; Ctrl+J toggle log; Esc closes flyouts. Menu items show icons (16 px) only for Restore and Check for updates; elsewhere text only to keep menus calm. Menu item height 32, flyout radius 8, E2 shadow.

## 7. Micro-interactions

| Element | Hover | Pressed | Selected | Focus |
|---|---|---|---|---|
| List row | overlay.hover, 83 ms | overlay.pressed | accent.subtle + left pill grows scaleY 0 to 1, 120 ms ease-out | ring |
| Driver card | overlay.hover | overlay.pressed | border 1 to 2 px color change 120 ms; check glyph scale 0.8 to 1 + fade 150 ms `cubic-bezier(0.1,0.9,0.2,1)` | ring |
| Primary | accent.hover | accent.pressed + scale 0.98, 50 ms | n/a | ring |
| Secondary / subtle | btn.hover / overlay.hover | btn.pressed / overlay.pressed | n/a | ring |

Use `Transitions` on `Background`, `BorderBrush`, `Opacity`, `RenderTransform` only (no layout animation except banner/section reveal, 200 ms, slide 8 px).

**Install button label/state** (bind `InstallButtonText`, `InstallEnabled`, `PolicyAllowed`, `IsBusy`):
- No device selected: "Install driver", disabled.
- Device without driver: "Install driver". Same family as target: "Reinstall driver". Otherwise: "Replace driver". Never append the driver name to the button (the Driver change strip already says it); do add it to the busy label.
- Denied by policy: label unchanged, disabled, tooltip + banner show the reason.
- Busy installing: spinner + "Installing WinUSB...", disabled; status bar "Installing WinUSB driver...".
- Success: label transitions to "Reinstall driver" after the rescan; list row driver chip cross-fades (150 ms) to the new driver; success result bar shown; focus returns to the primary button.
- Failure: label returns to its pre-click label; danger result bar shown; log auto-expands; focus moves to the result bar (screen-reader announcement).
Progress is indeterminate (no percentage exists in the VM); if the core later reports phases, show them in the busy label ("Signing...", "Installing...").

## 8. Dark/light specifics and accessibility

- Cards in light use bg.surface (white) on bg.window (#F3F3F3) with E1 shadow + border; in dark, elevation is expressed with lighter surface (#252525 on #1B1B1B) and border only, no shadows.
- Primary text color flips: white on accent in light, near-black (#0B0B0B) on the light-blue accent in dark. Do not reuse accent as text on tinted selection in dark without checking: accent #4DA3F0 on #2A4158 = 4.6:1 (ok for 14 px semibold; use text.primary for names anyway).
- Status tints are always paired fg/bg/border triples from 4.1; never hard-code colors in XAML (removes the `#FFF3CD`/`#C62828` hard-codes).
- Contrast: all text >= 4.5:1 (values listed), non-text UI (control borders, focus ring, selected borders, icons that carry meaning) >= 3:1. Disabled is exempt but also paired with a tooltip reason when disabled by policy.
- State never relies on color alone: selected = border weight + check glyph; policy = icon + title text; chips have text; log levels have a 12 px glyph before the message in addition to color (info none, warn triangle, error x).
- Keyboard order: command bar to filter box to device list (one stop, arrows) to header name field to driver group (one stop, arrows) to pack folder / advanced toggle to footer buttons to log toggle to Clear. Ring visible on all, 2 px with 2 px gap, never clipped (margin on host, `ClipToBounds=false`).
- Targets: icon buttons 32x32 (min 24), row 56, cards >= 52.
- Screen readers: set `AutomationProperties.Name` on icon-only buttons and chips; picker cards use Name = driver name, HelpText = description; status text and result bar are live regions; list items announce name, IDs and driver.
- High contrast / forced colors: tokens fall back to system colors (map border.control, text.*, accent to `SystemColors` in a third ThemeDictionary if Avalonia exposes a high-contrast variant; verify, since Avalonia 12 support varies).
- Text scaling: tolerate 150% system scaling at min size 720x520 (content scrolls; footer remains reachable). No fixed-height text containers except rows with ellipsis.
- Reduced motion: honor the OS "animation effects" setting if Avalonia surfaces it (platform settings); otherwise disable all Transitions behind one `PfAnimationsEnabled` resource.

## 9. Implementation order (biggest visual win first)

1. **Tokens + base styles** (App.axaml theme dictionaries, font families, button/textbox/chip styles, remove hard-coded colors and the emoji arrow). Instantly fixes dark-mode admin banner and gives the system look. (~0.5 day)
2. **Remove the menu bar; add command bar** (Rescan / Device / Tools / Advanced) and move the filters to the list header flyout and Clear log to the log drawer. Largest structural cleanup.
3. **Two-pane layout with device list** replacing the ComboBox and the VID/PID/MI/Driver text boxes; row template with chips; detail header with inline name + ID chip.
4. **Driver cards + Driver change strip** (add `Description`/`RequiresPack` to `DriverChoice`).
5. **Footer: primary button, verdict (allowed quiet / denied banner), result InfoBar** (add `ResultKind/ResultMessage`).
6. **Admin banner restyle + status bar + elevation badge + busy bar.**
7. **Log drawer** (collapse, splitter, mono columns, levels via `LogEntry`).
8. **Empty/error/skeleton states, Advanced section, pack row validation.**
9. **Narrow breakpoint, filter box, transitions, F-key accelerators, automation properties pass.**
10. Later: Mica backdrop + extended client area with a custom title area (keep tokens opaque so contrast does not depend on the wallpaper), icon polish, localization of descriptions.

Icons (16 px, single-color `Path` geometries, stroke 1.5 / fill text color via `Foreground`): usb-plug, refresh, chevron-down/up/right, filter, search, pencil, copy, check-circle, shield, shield-check, shield-x, alert-triangle, x-circle, folder, download, lock, info. Source from the MIT-licensed Fluent UI System Icons SVGs (embed path data in a `PfIcons.axaml` resource dictionary; no icon font, no new package).
