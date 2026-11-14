# PlugForge UI review, round 3 (final)

Reviewed: `ui-design/v3/main-dark.png`, `main-light.png` (1000x680 @2x, Advanced on, banner showing), `narrow-dark.png` (720x520 @2x), `store-light.png`, `tree-light.png`, `confirm-light.png`. Coordinates are logical px.

## Scores

| Axis | R1 | R2 | R3 | Note |
|---|---|---|---|---|
| Visual design | 7.5 | 8.0 | **8.5** | Main window is cohesive in both themes: balanced 82 px cards, correct chips, blue toggle on the 984 edge, quiet footer. The secondary windows lag behind it. |
| Usability | 7.0 | 7.0 | **8.0** | Names no longer truncate, one primary, clear states, compact mode works. Remaining gaps are small: cropped WCID row, hidden driver descriptions at narrow, cryptic confirm dialog. |
| Polish | 6.5 | 7.0 | **7.5** | Alignment is now right. Still missing: any motion, a scroll fade, a few baseline and scrollbar inconsistencies in the Driver Store, an essentially empty USB Tree window. |
| Narrow (720x520) | n/a | 5.5 | **7.0** | See below. |

## Is narrow mode acceptable now?
**Yes, acceptable to ship.** The header is no longer clipped (tile is 30 px below the card top), all four drivers fit without scrolling in the 2x2 grid, the 256 px list shows about five rows, and the primary is fully visible. Two defects remain (fix 2). It is a usable 720 px layout, not yet a refined one.

## Verdict: does it feel modern?
**Yes.** It reads as a Windows 11 / Fluent 2 era tool, not Zadig: neutral surfaces, one accent, card picker, state chips, mono for identifiers, a command bar instead of menus, consistent radii and spacing. What keeps it from feeling premium (Linear/Raycast level) is motion (every state change is an instant swap), the lack of any brand moment (no wordmark or mark; the app identity exists only in the title bar), and secondary windows that still look like default controls. Fix those and it is a strong 9.

## Top 6 remaining fixes

### 1. Default window still overflows with Advanced on and the banner showing
The WCID card is cut off by the footer divider (card bottom border hidden; the scroll thumb spans about 75% of the track). At 1000x680 with the banner this is the default for any non-admin Advanced user. Cheapest combination, about 30 px total:
- Section gap in the install card `Spacing 20` to `16` (saves 12).
- WCID row `MinHeight 56` to `48`, `Padding 16,8` (saves 8).
- Card padding `24,24,24,16` to `20,20,24,12` (saves 8).
- Driver cards `MinHeight 82` to `78` (saves 8).
Add the 16 px fade (from `PfBgSurface` to transparent, `IsHitTestVisible=False`) at the bottom of the scroll viewer, only while `ScrollViewer.Offset + Viewport < Extent`, so any residual cropping reads as intentional scrolling.

### 2. Narrow: footer note silently truncated, description and pack cue lost
- The note renders "Needs / administrator" in about 100 px with no ellipsis (`MaxLines=2` clips the rest, "rights to install" disappears), because the primary keeps its 230 px width. In compact mode: hide the note (the button label "Relaunch as administrator" already says it), make the primary `HorizontalAlignment="Stretch"`, and add the information to the status bar badge instead: when `NeedsElevation`, text `Standard user: admin needed to install`, text `PfWarningFg`, shield glyph `PfWarningIcon` (this was proposed in round 2 and is not in the shots; the badge still reads neutral "Standard user" at both sizes).
- Compact cards show name only, so users cannot tell what each driver is or which ones need a pack. Add (a) one caption line under the 2x2 grid showing the selected driver's description (12/16, `PfTextSecondary`, wraps to 2 lines, `Margin="0,8,0,0"`; the card has about 30 px of spare height, enough for one line, so let it scroll if it wraps), and (b) a 12 px "Pack" warning chip right of the name on libusb-win32 and libusbK (name about 90 px + 6 + chip about 36 fits the 152 px inner width).

### 3. Driver Store window: restyle to match the main window
- Columns: the grid uses only the left 70% of its width while "Realtek Semiconductor ..." and "Advanced Micro Device..." truncate. Set widths: Package `Auto` (min 120), Provider `2*`, Class `1.2*`, Version `1*`, Date `96`, Devices `2*`.
- Baselines: "oem0.inf" (mono, larger/bolder) sits about 5 px above Provider text and about 8 px above Version (mono, smaller). Set every cell `VerticalAlignment="Center"`; both mono columns Cascadia Mono 13/18 regular; sans columns 14/20; row `MinHeight 36`.
- Scrollbar is the classic expanded Fluent one (arrow buttons, track fill) while the main window has thin overlay bars. Style `DataGrid /template/ ScrollBar` and `ScrollViewer` with `AllowAutoHide="True"`, hide the repeat buttons, width 8.
- Header row: `PfBgSurfaceAlt`, 12/16 semibold `PfTextSecondary` (currently 14 px, as heavy as the data); add a 1 px `PfBorderDivider` between rows (or zebra `#0A000000`); selected row = `PfAccentSubtle` plus the 3 px pill; hover = `PfOverlayHover`.
- Copy: "208 of 208 package(s) shown." becomes "208 of 208 packages". "Remove selected" should be a danger-text secondary button when enabled (`PfDangerFg` text, `PfDangerBorder` border, no fill) and ask for confirmation.
- Toggle row: label baseline matches the toggle, good; give the filter `TextBox` the same `PfBorderControl` stroke weight as other inputs (it is slightly darker than the neighbors).

### 4. USB Tree window looks empty/unfinished
It shows only "1 root(s)" in mono, no expander, no icons, no chips, with a large empty white card. Define a tree template: row height 32, indent 20 px, 12 px chevron expander (`PfTextSecondary`), 20 px usb/hub glyph, name (14/20), mono `VID:PID` caption, driver chip on the right (same chips as the main list); selected = accent subtle plus pill. Add an empty state (icon, "No USB devices found", Rescan) and an expanded-by-default root level. Replace the bare "Done." status with the status-bar pattern (icon, caption, elapsed). If "1 root(s)" is a real node, it should be a controller row ("USB Root Hub" with a count chip), not raw mono text.

### 5. Confirmation dialog: make it a decision, not a question
Current text is a plain two-paragraph message with "No" / "Yes" buttons. It confirms installing a certificate into the machine Root and Trusted Publisher stores, a security-relevant act.
- Title row: "Replace driver?" 16/24 semibold; body 14/20 secondary: Generic Dev Board with a mono `1209:0001` chip, "WinUSB replaces (none)".
- Put the certificate sentence in a warning banner (`PfWarningBg`, 1 px `PfWarningBorder`, radius 8, padding 12,8, shield glyph): "A self-signed certificate will be installed in the machine Root and Trusted Publisher stores."
- Buttons: `Cancel` (secondary, default for Esc and initial focus) and `Replace driver` (primary, label matches the action: "Install driver" / "Reinstall driver"). Right-aligned, 40 px, 8 px gap, in the existing `PfBgSurfaceAlt` footer. Initial focus on Cancel avoids accidental Enter on a security prompt; `Ctrl+Enter` can still confirm.
- Width 480, padding 24; icon removed in favor of the title and banner icons.

### 6. Motion and token nits (final polish pass)
- Add transitions (not yet present): `Background`/`BorderBrush` 83 ms `CubicEaseOut` on rows, cards, buttons; check circle opacity 0 to 1 plus scale 0.8 to 1 in 150 ms; selection pill `ScaleTransform` Y 0 to 1 in 120 ms; banner and result bars height plus opacity 200 ms; log drawer height 200 ms.
- Dark toggle fill reads royal blue (about #3E8BEF) next to the sky-blue primary (#4DA3F0). Override `ToggleSwitchFillOn` with `PfAccent` (and hover/pressed with `PfAccentHover`/`PfAccentPressed`); light already matches.
- `(none)` in the Current driver chip should be `PfTextTertiary` regular, not mono primary, so only the target chip carries emphasis.
- Banner dismiss `X` is visually heavier than other glyphs: 14 px, stroke 1.5, `PfWarningFg` at 70% opacity; hit target stays 32x32.
- Filter icon right edge (x=347) and chip right edges (x=336) differ by 11 px; align the filter button's right edge to the chip edge, or inset the header by the 8 px scrollbar gutter plus 12 px row padding.
- Still deferred and fine for later: search box, log splitter. Tab-through screenshots to verify the focus ring remain outstanding; the ring cannot be assessed from any shot so far.
