# PlugForge UI review, round 2

Reviewed: `ui-design/v2/main-dark.png`, `main-light.png` (1000x680 @2x, Advanced on), `narrow-dark.png` (720x520 @2x, a 1440x1040 file, Advanced off), and the current `MainWindow.axaml`. Coordinates are logical px.

## Scores

| Axis | R1 | R2 | Why |
|---|---|---|---|
| Visual design | 7.5 | **8.0** | Wide layout is now coherent: tidy rows, single ID chip, summary line, quiet cards, blue toggle, light-theme chips visible. Held back by cards with dead space and a clipped footer note. |
| Usability | 7.0 | **7.0** | Wide is better (no truncated names, one action). Narrow is worse than it should be: the header is scrolled off and only one driver card is visible. Footer note is cut off mid-word. |
| Polish | 6.5 | **7.0** | Alignment is mostly right now. Remaining: chip text style bug, 12 px toggle misalignment, stray underline under the title, no transitions. |
| Narrow mode alone | n/a | **5.5** | Breakpoint only changes columns and hides the note; it does not reduce density. |

## Was anything in round 1 implemented badly?
Yes, three things:
- **Chip text styles:** the `No driver` chip text renders 14 px regular in the primary text color (whitish in dark, black in light) while `WinUSB` chips are 12 px semibold. The style `Border.chip > TextBlock` only matches a direct child; the warning chip wraps its text in a `StackPanel`. Cosmetic but very visible on the selected row.
- **Footer note (round 1 item 3):** it is clipped under the Extract button ("Install WinUSB after relaunchi|"). Cause: the note sits in a horizontal `StackPanel`, which measures with infinite width, so `TextWrapping` and `TextTrimming` never engage, and the `*` column only has about 150 px.
- **Right edge rule (item 5):** the Advanced toggle ends at x=972 (wide) and x=691 (narrow), not 984/704. `ToggleSwitch` has about 12 px of built-in right margin. Rescan, banner, card and footer edges are now correct.

Everything else from round 1 landed well: row restructure and chip alignment, single ID chip with copy, pack-required chip, card borders and padding (text no longer jumps), selection pill, section labels, status icon. One note: the second device row in all screenshots is rendered in hover state (pointer parked over it); move the pointer off-window before capturing, otherwise reviews mistake it for a selection.

## Prioritized fixes (10)

### 1. Narrow: the install card is scrolled and the header is clipped (bug)
The tile top is 4 px below the card edge, the scroll thumb is not at the top, and the selected WinUSB card sits flush against the viewport bottom. `ListBox` auto-scrolls to its selected item and the outer `ScrollViewer` follows it. Fixes:
- `ListBox.cards`: `AutoScrollToSelectedItem="False"`.
- On `SelectedDevice` change, `scrollViewer.ScrollToHome()` (code-behind, or an attached behavior), so switching devices starts at the top.
- Verify: at 720x520 the tile top must sit 25 px below the card top.

### 2. Narrow: make it dense, not just one column
At 720x520 the body has only about 338 px of height (banner 48 + command bar 50 + log 32 + status 28 eat the rest). One-column cards are 109 px each (four of them = 436 px), so one card is visible and the other three are hidden. Define a compact density that applies when width < 900 **or** height < 600:
- Left column `264` (min 248) instead of 340; card becomes about 412 wide, content 364.
- Driver picker: 2x2 grid, each card `MinHeight="48"`, `Padding="12,8"`, name only (14 semibold) plus the check circle (hidden until selected). Under the grid, one caption line (12/16, text.secondary, wraps to 2 lines) shows the selected driver's description, and "Needs a driver pack." appended when `RequiresPack`. This costs about 48+8+48+8+32 = 144 px instead of 436.
- Summary line and header: header tile `48`, title 18/24 (not 20/28) so the header is about 56 px, saving 16 px.
- Footer: primary `HorizontalAlignment="Stretch"` (full width), footer padding `16,12`; the note moves above it only if there is room (see item 3).
- Banner: hide at height < 600 and rely on the footer note plus the status bar badge (turn the badge into warning style: `PfWarningFg` text, shield glyph `PfWarningIcon`, text "Standard user: admin needed to install").

### 3. Footer note is clipped: use two rows
Fix the actual cause, then fix the budget. Replace the horizontal `StackPanel` with a `Grid` row so wrapping and ellipsis work, and stack the footer: row 0 = note (icon + caption, full width, `TextWrapping="Wrap"`, max 2 lines, text.secondary), row 1 = buttons right-aligned (Extract, then primary), `Spacing` 10 px. When there is no Extract button (Advanced off) keep the single row: note left, primary right (the note then has about 330 px, enough for the elevation hint on one line). Footer height becomes about 98 px in the two-row case; offset it with items 4 and 8.

### 4. Driver cards waste about 54 px: put "Pack required" next to the name
`UniformGrid` equalizes all cards to the tallest, which now includes the chip row; WinUSB and USB Serial show about 40 px of empty space. Move the chip inline: title row = name (14 semibold) + 8 px + warning chip (`Padding="6,1"`, 12 px), check circle stays at the far right. Remove the sentence "Needs a driver pack." from the two descriptions (the chip says it): "Legacy libusb 0.1 API for older tools." and "Fast, WinUSB-compatible API with extra features." Target card height: `MinHeight="82"` (`Padding="16,12"`), so the 2x2 block is 172 px instead of 228.

### 5. Chip text style bug
Change `Border.chip > TextBlock` (and the `.accent`, `.warning`, `.mono` variants) to descendant selectors (`Border.chip TextBlock`), or put a `chiptext` class on every chip's TextBlock. Check "No driver": 12/16 semibold `PfWarningFg` (#FCD35A dark, #7A4A00 light), and the same for the alert-glyph variant. Re-shoot to confirm both themes.

### 6. Toggle misalignment and hue
- Command bar `Margin="8,0,16,0"` becomes `8,0,4,0` (the ToggleSwitch carries about 12 px of internal margin), so its visible edge lands at x=984 (narrow: 704). Same check on the WCID toggle in the Advanced card (its right edge should be 16 px from the card's inner edge, currently about 28).
- Dark toggle fill is a deeper blue than the primary button (looks about #3E8BEF versus #4DA3F0). Override `ToggleSwitchFillOn` / `ToggleSwitchFillOnPointerOver` / `ToggleSwitchFillOnPressed` with `PfAccent` / `PfAccentHover` / `PfAccentPressed` and `ToggleSwitchKnobFillOn` with `PfAccentTextOn`, so both match. In dark, the knob should be `#0B0B0B`, not white.

### 7. Title field: the resting underline looks like a stray rule
There is a 1 px `PfBorderCard` line under the name that stops after 200 px, which reads as a half-width divider between title and chips. Make the resting border transparent; show it on hover (`PfBorderCard`) and on focus (2 px accent bottom edge). Keep the pencil glyph as the affordance, but at rest use `PfTextTertiary` and on hover `PfTextPrimary`. Also give the chip row `Margin="4,0,0,0"` consistently (already there) and keep the title's left padding at 4 so text and chip align.

### 8. Reclaim height in the default window (Advanced on, admin banner)
At 1000x680 with Advanced on the WCID section is still below the fold (scrollbar thumb covers about two thirds). After items 4 and 6, calculate: content about 470 px versus 398 px viewport with the two-row footer. Make the banner dismissible (X, 32 px icon button, hides for the session; state is still visible in the footer note and the status badge). This reverses my round-1 "no dismiss" call: with the footer note and badge in place, the banner is a tutorial, not the only signal. Also drop the "Advanced" label above the WCID row when it is the only option (the card title "Use WCID driver" suffices): saves 24 px. Target: no scrolling at 1000x680 with Advanced on and the banner dismissed.

### 9. List polish
- Row height: chip height is 22 and the row is about 67 px; reduce chip `Padding="6,1"` and row `Padding="12,8"` so rows are 58 to 60 px (about 9 px per row, nearly one extra row visible at 520).
- Selection pill: inset it 4 px from the left edge (`Margin="-8,0,0,0"`, so it sits inside the rounded row, not on the corner) and use `Height="16"`.
- Reserve a gutter for the overlay scrollbar: `ListBox.devices` `Padding="0,0,8,0"` (currently the thumb overlaps the selected row's right edge at x=353 versus the row edge at 356).
- Hover: make `PfOverlayHover` rows distinct from selected by also forcing hover to use the window-bg overlay only (current gray in light is acceptable).

### 10. Motion and finishing (not started)
Add `Transitions` (100 to 150 ms): `Background`/`BorderBrush` on list rows, cards, buttons (83 ms, `CubicEaseOut`); selected card check icon `Opacity` 0 to 1 plus `ScaleTransform` 0.8 to 1 over 150 ms; selection pill `ScaleTransform` Y 0 to 1 over 120 ms; banner/result bar height + opacity 200 ms. Add the 16 px fade above the footer when the scroll viewer can scroll (`LinearGradientBrush` `PfBgSurface` to transparent, `IsHitTestVisible=False`). Log splitter (4 px, 120 min, 50% max), search box (32 px, above list, Ctrl+L) and the screenshots of empty, busy, error, denied and result states should follow in round 3.

## Smaller notes
- Verify keyboard focus rings with a Tab-through screenshot per control (not visible in these shots): rings must not be clipped by the card/scroll viewer (`ClipToBounds` on the card; give the scroller 4 px inner margin).
- The log last-line is secondary mono in all shots. If that line is meant to be a warning ("Self-signing installs a certificate..."), emit it as `Warn` so the amber glyph and dot show; the drawer is the only place users learn about the certificate side effect.
- `Current driver (none) -> WinUSB`: fine, but when current is `(none)` render `(none)` in `PfTextTertiary` (not mono primary) so "WinUSB" is the only emphasized chip.
- Primary (dark) at `#4DA3F0` is still the loudest object on the page. If it reads too bright against the dark card, `#3D95E6` with `#0B0B0B` text is 6.0:1 and quieter; decide after the toggle fix so the two accents match.
