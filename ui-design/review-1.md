# PlugForge UI review, round 1

Reviewed: `ui-design/v1/main-{dark,light}.png` (1000x680 @2x), `MainWindow.axaml`, `Styles/Controls.axaml`, `Styles/Tokens.axaml`. Coordinates below are logical px (screenshot px / 2).

## Scores

| Axis | Score | Why |
|---|---|---|
| Visual design | **7.5 / 10** | Token system, two-pane structure, card picker and banner/chip language are all right and both themes hold together. Loses points for redundancy (target driver shown twice), a few heavy outlines, and a teal toggle. |
| Usability | **7 / 10** | The flow reads left to right and the primary is clear. Loses points for truncated, near-identical device names, the Advanced option falling below the fold at the default size, the duplicated "Relaunch" button, unlabeled VID/PID chips, and no visible keyboard focus. |
| Polish | **6.5 / 10** | Several 4 to 8 px alignment misses, a 1 px text shift on selected cards, floating pencil, no transitions, no focus ring, no selection pill, light-theme chips almost invisible. |

What already works and should not change: the accent primary (contrast is good in both themes), the check-circle plus 2 px border on the selected driver card, the policy one-liner in the footer, the severity banner colors, the collapsed log with last line, the elevation badge, the neutral surfaces in dark.

## Prioritized fix list (12)

### 1. Device list rows: stop truncating, align chips to the ID line (highest impact)
Two rows read "FT2232H Dual USB-UART/F..." and "FT2232H Dual USB-UART/..." and are indistinguishable. Cause: the chip sits in its own column (`Grid.Column=2`, bottom-aligned) and steals about 110 px from the name, and it floats about 7 px above the ID baseline.
- Restructure the row to the spec: line 1 = name spanning both columns, `MaxLines="2"`, `TextWrapping="Wrap"`, `TextTrimming="CharacterEllipsis"`, full text in `ToolTip.Tip`. Line 2 = ID (left) and chip(s) (right, `VerticalAlignment="Center"`, same line).
- Row: `MinHeight="60"` (auto-grows to ~78 when the name wraps), `Padding="12,10"`.
- ID text: change `0403:6010/00` to `0403:6010 · MI 00` (the "/" is cryptic; use "MI 00" per spec, mono 12).
- Left pane `Width="340"` (MinWidth 300), card shrinks to 616 and still fits two 280 px cards.
- Header ("Devices", count) margin `12,0,0,4` so its text aligns with the tile (x=28), not x=20.

### 2. Remove the duplicated "Will install" block; reclaim about 110 px
"Driver change" (heading + two 48 px pills) and the selected card both say "WinUSB". Meanwhile the Advanced section (the demo has Advanced on) is below the fold, with a scrollbar appearing in the card at the default size.
- Delete the "Driver change" heading and the "Will install" pill. Replace with one 32 px summary line directly under the header chips: `Current driver` caption + mono chip `FTDIBUS 2.12.36` (or `(none)` in text.tertiary), then a 12 px arrow, then chip `WinUSB` (accent chip). Show the arrow part only when `SelectedDriver` differs from current; otherwise the second chip reads "Reinstalling WinUSB".
- Result: Advanced/WCID row and the footer are visible without scrolling at 1000x680 with the admin banner showing. Verify at 720x520 that scroll still works with the footer pinned.

### 3. Banner and primary are the same action: drop one
In the screenshots "Relaunch as administrator" appears twice (banner button and the footer primary), and the banner's gray button on warning tint is the weakest control on screen.
- Remove the button from the banner (keep icon + text, `MinHeight="40"`, `Padding="12,0"`, vertical center). The footer primary is the single action.
- Add the intent to the footer's left text when not elevated, so the user sees what will happen: "Install WinUSB after relaunching as administrator" (caption, text.secondary), replacing the allowed-policy line only when `NeedsElevation`; keep the shield-check policy icon.

### 4. Header: unlabeled ID chips, floating pencil, tile mismatch
- `1209` and `0001` as two bare mono chips are ambiguous. Use the spec: one mono chip `1209:0001` with a 12 px copy glyph (click copies, announces "Copied"), plus `MI 01` chip when composite. Keep vendor as plain 14 px secondary text after it.
- The pencil is at x=950, about 350 px from the end of the name. Either (a) make the name a `TextBlock` plus a 24 px icon button right after it that swaps to the TextBox (F2), or (b) give the inline TextBox a resting 1 px bottom border (`PfBorderCard`) and `MaxWidth="420"` with the pencil inside at its right end.
- The 48 px tile is top-aligned while title plus chips is about 66 px high, so chips hang below the tile. Use tile `56x56`, `CornerRadius="12"`, icon 28, `VerticalAlignment="Center"`.

### 5. Edge alignment: adopt one 16 px rule
Measured left edges in the card region: banner 16, status icon 16, log chevron 19, header text 20, command bar icon 22, row tile 28. Right edges: toggle 976 vs card 984; strip pill 958 vs picker cards 950; footer content 366/966 vs body content 373/950.
- Command bar: `Margin="8,0,16,0"` (subtle buttons carry their own 8 px padding, so icon lands on x=16; toggle right edge on 984).
- Driver cards: each item `Margin="4"`, `ListBox` `Margin="-4"`, which removes the 8 px dead strip on the right of the 2x2 grid.
- Footer: `Padding="24,16"` to match the 24 px body padding.
- Log row: left `Margin="8,0"` becomes `4,0` so the chevron glyph sits at x=16.
- Make the summary line from item 2 and the picker share the same left/right edges.

### 6. ToggleSwitch uses the system teal: bind it to our accent
Both screenshots show a teal "Advanced" toggle that fits neither accent. Fix globally rather than per control: in `App.axaml`, `FluentTheme.Palettes` with `ColorPaletteResources` for `Light` (`Accent="#0F6CBD"`) and `Dark` (`Accent="#4DA3F0"`). This also fixes scrollbar, selection, progress bar, checkbox. Fallback: override `ToggleSwitchFillOn`, `ToggleSwitchFillOnPointerOver` (`PfAccentHover`), `ToggleSwitchFillOnPressed` (`PfAccentPressed`), `ToggleSwitchKnobFillOn` (`PfAccentTextOn`).

### 7. Keyboard focus is missing (accessibility blocker)
`Tokens.axaml` has no `PfFocusRing` and `Controls.axaml` has no focus style, so focus falls back to the Fluent default. Add `PfFocusRing` (`#1A1A1A` light, `#FFFFFF` dark) and a `FocusAdorner` for Button, ToggleButton, ListBoxItem (`:focus-visible` only) and TextBox: a `Border` `BorderThickness="2"`, `BorderBrush=PfFocusRing`, `Margin="-4"` (2 px gap + 2 px ring), `CornerRadius` = control radius + 2. Driver cards and device rows: the ring should wrap the card, not the inner content. Verify Tab order through command bar, list, cards, toggle, footer, log.

### 8. Driver cards: quieter resting state, no 1 px text jump
- Unselected cards use `PfBorderControl` (#858585 dark / #8A8A8A light), which is the heaviest outline on screen, in dark it reads as four bright boxes. The card's identity comes from its text, and selection is carried by border weight, fill and check glyph, so use a decorative stroke: new token `PfBorderCardStrong` `#CFCFCF` light / `#4A4A4A` dark. Hover: border `#B0B0B0` / `#6A6A6A`.
- Selected card has `BorderThickness=2` while others have 1, so "WinUSB" is 1 px left of "libusbK" in the same column. Add `Padding="15,11"` to the `:selected` ListBoxItem style (padding does not live on the presenter in this setup; set it on the item style, not under `/template/`).
- Add the "Pack required" warning chip (12 px, spec 5.4) bottom-left of libusb-win32 and libusbK, and a pressed state (`PfOverlayPressed`).

### 9. Selection pill on list rows is specified but not drawn
The `selbar` styles exist but no element in the template uses them. Add `<Border Classes="selbar" Width="3" Height="16" CornerRadius="2" Background="{DynamicResource PfAccent}" HorizontalAlignment="Left" VerticalAlignment="Center" Margin="-12,0,0,0"/>` as the first child of the row grid (negative margin puts it at the row's left edge). Also add the 120 ms `Transitions` on `Background` for list rows and cards; there are no transitions anywhere yet.

### 10. Chips are nearly invisible on the light window background
In light, the list chip (`#EDEDED`) sits on `#F3F3F3`: contrast about 1.1:1 for the fill, so "WinUSB"/"libusbK" read as plain text. Give every chip a 1 px border: neutral `#D9D9D9` light / `#444444` dark, and set neutral fill to `#E6E6E6` in light (keep `#EDEDED` inside the white card via a `chip.onsurface` variant only if needed). Same border treatment for accent/warning chips using their own border tokens. Add `PfChipNeutralBorder`.

### 11. Typography hierarchy is too flat
Section labels ("Target driver"), card names and device names are all 14/20 SemiBold, so nothing is subordinate. Change section labels (`Target driver`, `Advanced`, `Driver pack folder`) to Caption 12/16 SemiBold text.secondary (`TextBlock.section`), 8 px above content, 20 px below the previous block. Keep 14/20 semibold for card and row names. Result: labels recede and the cards and Title lead.

### 12. Log and status bar refinements
- The collapsed last line is always secondary mono; color it by level (warn `PfWarningFg`, error `PfDangerFg`) and add the 12 px glyph. The shown line ("Self-signing installs a certificate...") is a warning, so the dot and color should show.
- Status bar: the green check on a plain count ("6 devices found.") implies success. Use a neutral info glyph (`PfTextSecondary`) by default; success only after an install (`ResultSuccess`), alert on error.
- Add the splitter (4 px, min 120, max 50%) and `Ctrl+J`. Add a 16 px fade (gradient from `PfBgSurface` to transparent) above the footer when the card content is scrollable.

## Smaller notes (not in the 12)
- Dark primary at `#4DA3F0` is bright but legitimate (7.3:1); if it feels loud next to the dark card, reduce to `#3D95E6` with `#0B0B0B` text (still 6.0:1).
- Banner shield outline reads as "security" rather than "needs elevation". Prefer the UAC-style shield with a small exclamation, or keep and rely on the text.
- Verify the Device/Tools `MenuFlyout` and the filter `Flyout` pick up `PfBgSurface`, `PfBorderCard`, radius 8 and the E2 shadow (not visible in screenshots); the default Fluent flyout in dark may not match tokens.
- Not-elevated state hides the Install button entirely, so a standard user never sees the Install/Replace label or a disabled Install; the item 3 footer text covers this.
- Empty state, error state and narrow breakpoint should be screenshot-reviewed in round 2.
