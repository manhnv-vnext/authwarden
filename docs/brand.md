# The AuthWarden brand

<img src="../assets/logo.svg" alt="The AuthWarden mark: a white A shaped like a gate, with a yellow bar across it, on a blue tile" width="120">

The mark is an A drawn as a gate. Its crossbar is the check on who is calling, and it runs past both sides to bar the way. Take the bar out and the gate stands open, which is the bug AuthWarden looks for. The three route states are the same gate:

| <img src="../assets/brand/state-protected.svg" alt="Barred gate" width="40"> | <img src="../assets/brand/state-unprotected.svg" alt="Open gate" width="40"> | <img src="../assets/brand/state-unknown.svg" alt="Gate with a broken bar" width="40"> |
|:---:|:---:|:---:|
| `protected` | `unprotected` | `unknown` |

## Files

| File | Use it for |
|:---|:---|
| [`assets/logo.svg`](../assets/logo.svg), [`assets/brand/icon-512.png`](../assets/brand/icon-512.png) | The icon: avatars, favicons, lists |
| [`assets/brand/lockup-light.svg`](../assets/brand/lockup-light.svg), [`lockup-dark.svg`](../assets/brand/lockup-dark.svg) | Icon and name, for light and for dark pages |
| [`assets/banner.svg`](../assets/banner.svg) | Icon and name on their own background, where a page may be light or dark |
| [`assets/brand/mark-black.svg`](../assets/brand/mark-black.svg), [`mark-white.svg`](../assets/brand/mark-white.svg) | One colour only |
| [`assets/social-preview.png`](../assets/social-preview.png) | The picture that links to the repository show (set in the GitHub settings of the repository) |

## Colours

| Name | Value | Where |
|:---|:---|:---|
| Cobalt | `#2346D8` | The tile |
| Signal | `#FFC933` | The bar, and commands on a dark background |
| Ink | `#141B34` | The name on a light page; dark backgrounds |
| Paper | `#FFFFFF` | The gate; the name on a dark background |
| Mist | `#A9B4D6` | Secondary text on ink |
| Sky | `#91A7FF` | Cobalt for text on ink |
| Protected, unprotected, unknown | `#1F9D61`, `#E5484D`, `#C58A0B` | The route states, and nothing else |

## Rules

- Write the name as **AuthWarden**. The command is `authwarden`, the npm package `authwarden-cli`.
- The bar is always there in the logo. A gate without it means `unprotected`.
- Keep a quarter of the icon's width free around it, and do not show it smaller than 16 px.
- No gradients, glows, outlines or other colours, and no shield or padlock beside it.
- The name is drawn, not typed, so do not set it in a font next to the icon. Use a lockup.
- The line that goes with it: *Find the API routes that never check who is calling.*

You may use the logo to refer to AuthWarden, in an article or a list of tools for example. Please do not use it for another project or in a way that suggests we endorse yours.

## Changing it

Everything is drawn from [`src/brand.js`](../src/brand.js) by [`scripts/render-brand.mjs`](../scripts/render-brand.mjs). Never edit a file in `assets/` by hand:

```bash
npm run brand -- --png   # needs Chrome; without --png only the SVG files are written
npm run demo             # the terminal picture in the README
```

`npm test` fails when a file does not match its source, or when the README shows a picture that is missing.
