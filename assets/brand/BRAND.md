# Fairwarn brand kit

The Fairwarn mark (`Flag-Cut Horizon`) combines three ideas in one simple shape: three descending report lines that form an **F**, a 45° signal-flag cut on the top bar, and a circular beacon dot beside the middle bar that reads as a sideways **i** / **!** (information and fair warning).

## Files

| File | Use |
|---|---|
| `fairwarn-symbol-color.svg` | Primary colour symbol on white or light backgrounds |
| `fairwarn-symbol-on-dark.svg` | Primary colour symbol on dark backgrounds |
| `fairwarn-symbol-black.svg` | One-colour black for print, monochrome, or single-ink use |
| `fairwarn-symbol-white.svg` | Reversed white on dark or photo backgrounds |
| `fairwarn-icon-tile.svg` | Rounded-square icon tile (GitHub org avatar, app icon, favicon base) |
| `fairwarn-lockup-horizontal-light.svg` | Horizontal symbol + wordmark on light backgrounds (README, reports, docs) |
| `fairwarn-lockup-horizontal-dark.svg` | Horizontal symbol + wordmark on dark backgrounds |
| `fairwarn-lockup-stacked-light.svg` | Stacked lockup on light backgrounds |
| `fairwarn-lockup-stacked-dark.svg` | Stacked lockup on dark backgrounds |
| `web-icons/` | `favicon.ico`, PNG icons (16/32/180/192/512px), `site.webmanifest`, and `<head>` snippet |

## Colour palette

| Role | Name | Hex | RGB |
|---|---|---|---|
| Dark surface / light-mode bars | Charcoal | `#141820` | `20, 24, 32` |
| Dark-mode bars | Warm Parchment | `#F5EFE4` | `245, 239, 228` |
| Beacon accent (on dark) | Signal Amber | `#F59E0B` | `245, 158, 11` |
| Beacon accent (on light) | Deep Signal Amber | `#D97706` | `217, 119, 6` |
| One-colour fallback | Ink Black / White | `#111111` / `#FFFFFF` | — |

## Usage rules

- **Clear space:** Keep at least the beacon dot's diameter (`1x`, `46` units on the 256 grid) empty around all four sides of the symbol or lockup.
- **Minimum size:** Symbol down to `16 px`; horizontal lockup down to `120 px` wide.
- **Don't:** Stretch, rotate, recolour the beacon dot to alarm red, add drop shadows or gradients, or swap out the bars for a different spacing.
- **Wordmark note:** The lockup SVGs use `Inter` / system geometric sans for clean web rendering. If sending a lockup to a print shop or vinyl cutter, outline the text in a vector editor first.
