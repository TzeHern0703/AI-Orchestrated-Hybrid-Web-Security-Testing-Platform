---
name: SecPlat
description: A security forecast for black-box and white-box scans. Many alerts, few warnings.
colors:
  ground: "#edf1f6"
  paper: "#ffffff"
  tint: "#e4eaf3"
  tint-2: "#f4f7fb"
  rule: "#d5dde8"
  rule-2: "#9eaec4"
  ink: "#13202f"
  ink-2: "#44536a"
  ink-3: "#56657c"
  navy: "#13294a"
  navy-2: "#0b1b33"
  navy-ink: "#ffffff"
  navy-ink-2: "#b9c7dd"
  btn: "#13294a"
  btn-2: "#0b1b33"
  btn-ink: "#ffffff"
  link: "#1b56ad"
  red: "#c8102e"
  red-ink: "#ffffff"
  red-text: "#b30d28"
  red-bg: "#fde7ea"
  amber: "#f2a900"
  amber-ink: "#2a1c00"
  amber-text: "#855400"
  amber-bg: "#fdf0d1"
  yellow: "#ffd83b"
  yellow-ink: "#2b2500"
  yellow-text: "#675500"
  yellow-bg: "#fff7d0"
  none: "#e1e7ef"
  none-ink: "#3c4a5d"
  none-text: "#4a586b"
  none-bg: "#eef2f7"
  clear: "#1d7a4b"
  clear-ink: "#ffffff"
  clear-text: "#1a6e44"
  clear-bg: "#e1f3e9"
  pending: "#dfe8f6"
  pending-ink: "#1d3b66"
  bb: "#1b56ad"
  bb-bg: "#e3ecfa"
  wb: "#6a3c9f"
  wb-bg: "#f0e8f8"
  track: "#e2e8f1"
  sev-critical: "#8a0c22"
  sev-high: "#c8102e"
  sev-medium: "#d99300"
  sev-low: "#6c809b"
  sev-info: "#b8c3d2"
  code-bg: "#0f1d33"
  code-line: "#1f3250"
  code-ink: "#dce6f5"
  code-dim: "#8fa3c0"
  code-accent: "#8fb9ff"
  code-act: "#f5c04a"
typography:
  display:
    fontFamily: "Atkinson Hyperlegible Next, system-ui, Segoe UI, sans-serif"
    fontSize: "34px"
    fontWeight: 800
    lineHeight: 1.12
    letterSpacing: "-0.02em"
  headline:
    fontFamily: "Atkinson Hyperlegible Next, system-ui, Segoe UI, sans-serif"
    fontSize: "22px"
    fontWeight: 700
    lineHeight: 1.35
  title:
    fontFamily: "Atkinson Hyperlegible Next, system-ui, Segoe UI, sans-serif"
    fontSize: "19px"
    fontWeight: 750
    lineHeight: 1.3
    letterSpacing: "-0.005em"
  body:
    fontFamily: "Atkinson Hyperlegible Next, system-ui, Segoe UI, sans-serif"
    fontSize: "16px"
    fontWeight: 400
    lineHeight: 1.55
    fontFeature: "tnum"
  label:
    fontFamily: "Atkinson Hyperlegible Next, system-ui, Segoe UI, sans-serif"
    fontSize: "13.5px"
    fontWeight: 700
    lineHeight: 1.3
  mono:
    fontFamily: "Atkinson Hyperlegible Mono, ui-monospace, Cascadia Mono, Consolas, monospace"
    fontSize: "13px"
    fontWeight: 400
    lineHeight: 1.55
rounded:
  tag: "4px"
  control: "6px"
  panel: "8px"
  pill: "999px"
spacing:
  xs: "6px"
  sm: "10px"
  md: "14px"
  lg: "20px"
  xl: "28px"
components:
  button-primary:
    backgroundColor: "{colors.btn}"
    textColor: "{colors.btn-ink}"
    rounded: "{rounded.control}"
    padding: "9px 16px"
  button-primary-hover:
    backgroundColor: "{colors.btn-2}"
    textColor: "{colors.btn-ink}"
  button-ghost:
    backgroundColor: "{colors.paper}"
    textColor: "{colors.link}"
    rounded: "{rounded.control}"
    padding: "7px 13px"
  button-ghost-hover:
    backgroundColor: "{colors.tint-2}"
  warning-red:
    backgroundColor: "{colors.red}"
    textColor: "{colors.red-ink}"
    rounded: "{rounded.tag}"
    padding: "5px 12px 5px 10px"
  warning-amber:
    backgroundColor: "{colors.amber}"
    textColor: "{colors.amber-ink}"
    rounded: "{rounded.tag}"
    padding: "5px 12px 5px 10px"
  warning-yellow:
    backgroundColor: "{colors.yellow}"
    textColor: "{colors.yellow-ink}"
    rounded: "{rounded.tag}"
    padding: "5px 12px 5px 10px"
  warning-none:
    backgroundColor: "{colors.none-bg}"
    textColor: "{colors.none-text}"
    rounded: "{rounded.tag}"
    padding: "5px 12px 5px 10px"
  warning-clear:
    backgroundColor: "{colors.clear-bg}"
    textColor: "{colors.clear-text}"
    rounded: "{rounded.tag}"
    padding: "5px 12px 5px 10px"
  warning-pending:
    backgroundColor: "{colors.pending}"
    textColor: "{colors.pending-ink}"
    rounded: "{rounded.tag}"
    padding: "5px 12px 5px 10px"
  status-confirmed:
    backgroundColor: "{colors.btn}"
    textColor: "{colors.btn-ink}"
    rounded: "{rounded.tag}"
    padding: "3px 10px"
  status-blackbox-only:
    backgroundColor: "{colors.bb-bg}"
    textColor: "{colors.bb}"
    rounded: "{rounded.tag}"
    padding: "3px 10px"
  status-whitebox-only:
    backgroundColor: "{colors.wb-bg}"
    textColor: "{colors.wb}"
    rounded: "{rounded.tag}"
    padding: "3px 10px"
  panel:
    backgroundColor: "{colors.paper}"
    rounded: "{rounded.panel}"
  top-bar:
    backgroundColor: "{colors.navy}"
    textColor: "{colors.navy-ink}"
    height: "60px"
  code-surface:
    backgroundColor: "{colors.code-bg}"
    textColor: "{colors.code-ink}"
    typography: "{typography.mono}"
    rounded: "{rounded.control}"
    padding: "10px 13px"
  input:
    backgroundColor: "{colors.paper}"
    textColor: "{colors.ink}"
    rounded: "{rounded.control}"
    padding: "8px 11px"
---

# Design System: SecPlat

## Overview

**Creative North Star: "The Security Forecast"**

SecPlat reads a security scan the way a public weather-warning service reads the sky: many alerts, few warnings. Every view leads with one warning level, named in words, and an impact matrix that places each result by how sure the platform is (the correlation engine's own status) and how bad it is (the worst severity linked to it). The problems both checks agree on sit alone in the red corner; everything else is visibly set aside, not hidden. The audience is non-technical first (examiners, managers, anyone watching a demo), so plain-language names lead and the technical name follows in a quieter weight.

The world is calm, public-service and legible. A deep forecast-navy top bar frames white panels on a pale blue-grey ground. Warning fills (red, amber, yellow) are a reserved vocabulary, clear green means only "no warnings", and the two sides of the evidence keep their own hues: blue for what was seen while attacking the running app, violet for what was found in the code, navy where both checks agree. Code (commands, captured traffic, proof) always sits on a deep navy surface, in both themes. One typeface family, Atkinson Hyperlegible Next with its Mono, carries everything. Surfaces are flat with hairline rules and soft ambient shadow; motion is short and explanatory (beats of the replay, a matrix cell lifting on hover) and fully suppressed under reduced motion.

Provenance: this world replaced "The Pathology Lab Report" in the 2026-12-16 redesign. The concept-seed roll never ran (the impeccable engine download stalled, so the engine was unreachable); the user chose this direction, rank 1 "Security forecast", from a hand-built round of four directions presented through the question tool. Everything below is recorded from the shipped code in `frontend/src/`.

**Key Characteristics:**
- One warning level per scan (red / amber / yellow / none / clear / pending), always named in words, never colour alone.
- The 3×3 impact matrix (how sure × how bad) is the signature on every scan.
- Blue = seen while attacking, violet = found in the code, navy = both checks agree.
- Green is reserved for "no warnings" and things that completed cleanly.
- Plain-language names first, technical names second.
- Code surfaces are deep navy in both themes.
- Light / Dark / Auto appearance, chosen in the top bar.

## Colors

A cool, public-service palette: navy and blue-grey neutrals carry the frame, and saturated colour is spent only on warning levels and the two evidence sides.

### Primary
- **Forecast Navy** (navy / btn): the sticky top bar, primary buttons, the "Both checks agree" status, the numbered markers in "What we found", completed phases in the replay, the user's Hepu messages. In light theme the button and the bar share one navy; `btn-2` / `navy-2` is the pressed/hover depth and the theme switch's well.
- **Link Blue** (link): links, ghost-button text, focus outlines (3px), the selected-tab-adjacent hover border.

### Secondary: the warning levels
Each level has four roles: a solid fill, the ink on that fill, the level as text on paper, and a quiet background.
- **Warning Red** (red / red-ink / red-text / red-bg): the "Red warning: Act now" level. Serious and both checks agree.
- **Warning Amber** (amber / amber-ink / amber-text / amber-bg): "Amber warning: Check soon". Also the active top-bar nav underline.
- **Warning Yellow** (yellow / yellow-ink / yellow-text / yellow-bg): "Yellow warning: Keep an eye on it".
- **No Warning** (none / none-ink / none-text / none-bg): "No warning: Noted", minor and unproven; the default for neutral pills and counts.
- **Clear Green** (clear / clear-ink / clear-text / clear-bg): "No warnings: Nothing to act on", plus steps that finished cleanly.
- **Pending Blue** (pending / pending-ink): "Check in progress", running pills, the live marker.

### Tertiary: the two sides of the evidence
- **Attack Blue** (bb / bb-bg): anything seen while attacking the running app (black-box): source chips, the "Seen while attacking" status and matrix column, distribution bars, the "seen live" side of each confirmed problem.
- **Code Violet** (wb / wb-bg): anything found by reading the code (white-box): source chips, the "In the code only" status, the "found in the code" side.

### Neutral
- **Forecast Ground** (ground): the page background, a pale blue-grey.
- **Panel White** (paper): every panel, card, drawer and the Hepu panel.
- **Tints** (tint, tint-2): table heads, section header bars, hover rows, quiet wells.
- **Hairlines** (rule, rule-2): 1px dividers; `rule-2` for control borders and inactive markers.
- **Ink ramp** (ink, ink-2, ink-3): body text, secondary text, tertiary labels and axis titles.
- **Track** (track): empty bar tracks, timeline spines, unplayed replay segments.
- **Severity ramp** (sev-critical … sev-info): only on severity distribution keys; severity chips in tables reuse the warning `-bg` / `-text` pairs.
- **Code Navy** (code-bg, code-line, code-ink, code-dim, code-accent, code-act): commands, captured traffic, request replays and proof blocks.

### Dark theme
Dark is a re-tinting of the same roles, applied under `prefers-color-scheme: dark` (Auto) and under `data-theme="dark"`: ground `#09111d`, paper `#0f1a2a`, ink `#e4ebf5`, the bar navy deepens to `#0c1a30`, warning texts lighten (red-text `#ff8b9b`, amber-text `#f5c04a`, clear-text `#6fd6a4`), bb `#8db8ff`, wb `#c7a8f2`, and code-bg deepens to `#070f1c`. Primary buttons switch from navy to a lifted blue (`#3a76d6`, hover `#2c62b8`) because navy would vanish into the dark bar and ground.

### Named Rules
**The Named Level Rule.** A warning level is always shown with its name in words ("Red warning", "No warnings") and an icon; colour only reinforces it. Never a bare coloured dot or swatch.

**The Reserved Fill Rule.** Solid red, amber and yellow fills belong to warning levels only. Tinted `-bg` / `-text` pairs may mark severity, errors and failed steps, but never a solid warning fill.

**The Green Means Clear Rule.** Green on screen only ever means "no warnings" or "finished cleanly". Trust lines, benefits and confirmations of a problem are neutral or navy, never green.

**The Two Sides Rule.** Blue is always "seen while attacking", violet always "found in the code", navy always "both checks agree". Do not reuse blue or violet for decoration.

**The Navy Code Rule.** Commands, traffic and proof sit on deep navy (`code-bg`) with light mono ink in both themes, so code is recognisable at a glance.

## Typography

**Display Font:** Atkinson Hyperlegible Next (with system-ui, Segoe UI, sans-serif)
**Body Font:** Atkinson Hyperlegible Next
**Label/Mono Font:** Atkinson Hyperlegible Mono (with ui-monospace, Cascadia Mono, Consolas)

**Character:** A single legibility-first family, self-hosted as variable woff2 (weights 200 to 800, SIL OFL), set heavy for headings and numbers so the forecast reads from across a room. Tabular figures are on globally so counts line up.

### Hierarchy
- **Display** (800, 34px, 1.12, -0.02em; 27px under 860px): page titles, balanced wrap.
- **Headline** (700, 22px, 1.35): the warning banner's plain verdict, replay beat titles. The banner's level name is 800 at 25px.
- **Title** (750, 19px, 1.3): panel and section headings; card titles step up to 21 to 23px.
- **Body** (400, 16px, 1.55): running text; leads at 16.5px capped at 62 to 70ch; the replay's "why" at 20px, 58ch.
- **Label** (700, 12.5 to 14px): badges, chips, column heads, form labels. Sentence case, no tracking, no uppercase.
- **Numbers** (800, 26 to 32px; 76px for the replay's confirmed count): facts, matrix counts, tallies.
- **Mono** (400, 12 to 13px): endpoints, file:line paths, commands, traffic.

### Named Rules
**The Plain Name First Rule.** Every problem is named in plain language first and its technical name follows in parentheses at 0.8em, weight 500, `ink-2` (for example "Database break-in (SQL injection)").

**The Mono Is For Machines Rule.** Mono appears only on things a machine reads: endpoints, paths, commands, packets. Never for labels or headings.

## Layout

A single centred column, max 1280px, with 28px gutters (16px under 860px) under a sticky 60px top bar. Panels stack with 20px between them. The scan detail opens with crumbs, the title row (status pill, Ask Hepu), a full-width warning banner (220px level tile, verdict, actions), then a two-column "at a glance" grid (impact matrix 1.1fr beside "What we found" 1fr), the step route, and tabs. Tabs put the plain views first (What to fix, Watch it work, Step by step, Full results) and the technical ones after a labelled divider (Cross-check, Network traffic, Every finding, Commands). Home is a heading, a two-option mode switch, a warning key, and an auto-fill grid of app cards (min 280px).

Spacing follows a loose 6 / 10 / 14 / 20 / 28px rhythm; panel headers pad 14px 20px, bodies 18px 20px. Breakpoints: 1100px (glance and buckets stack, banner drops its third column), 860px (single column, tables restack into grid rows, the evidence link turns vertical), 600px (the step route and replay phases stack vertically, tabs wrap), 560px (matrix drops its vertical axis title, app grid to one column). When Hepu is open on screens of 1320px and wider, the page pads right by 480px instead of being covered.

## Elevation & Depth

Flat panels with a soft, navy-tinted ambient shadow; depth comes mainly from white panels on the blue-grey ground and from hairline rules inside panels. Lift appears only as a response to hover on things you can open.

### Shadow Vocabulary
- **Resting** (`box-shadow: 0 1px 2px rgba(19, 41, 74, .06), 0 4px 14px rgba(19, 41, 74, .05)`): every panel, card, banner and the replay.
- **Lifted** (`box-shadow: 0 2px 4px rgba(19, 41, 74, .08), 0 10px 26px rgba(19, 41, 74, .10)`): hovered app cards and filled matrix cells, together with a 2px rise.
- **Overlay** (`box-shadow: -10px 0 34px rgba(7, 17, 31, .22)`): the evidence drawer and Hepu panel sliding in from the right over a 50% navy scrim.

Dark theme swaps the tint for black at higher opacity. Print removes all shadows.

### Named Rules
**The Lift On Intent Rule.** Surfaces are still at rest; only openable things (app cards, filled matrix cells) rise, by 2px, on hover.

## Shapes

Gently rounded, never pill-heavy: 4px for badges, chips, tags and code spans; 6px for buttons, inputs, matrix cells and code blocks; 8px for panels, cards and the banner; full pills only for scan-status pills and the live marker. Circles mark sequence: the numbered "What we found" markers, the step-route and timeline dots, the replay phase dots. Panels clip their contents (`overflow: hidden`) so header bars and tables meet the corners cleanly.

## Components

### Buttons
- **Shape:** gently rounded (6px).
- **Primary:** forecast navy fill, white text, weight 700, 9px 16px; large variant 12px 22px at 17px. Used for "Check this app".
- **Hover / Focus:** deepens to `btn-2` with a soft 2px 8px shadow; presses down 1px; 3px link-blue focus outline offset 2px.
- **Ghost:** white with a `rule-2` border and link-blue text, weight 650; hover tints and the border turns link blue.
- **Icon button:** borderless, `ink-2`, tint on hover.

### Warning badges (signature vocabulary)
- **Style:** 4px corners, weight 750, 14px (small 12.5px), a level icon then the level's name. Red, amber and yellow are solid fills; none, clear and pending are quiet tints.
- **Warning banner:** a level tile (icon, level name 25px/800, the action "Act now", "Check soon" …) beside the plain verdict and a facts row. A "No warning" or "No warnings" scan gets the clear-green tile.

### Impact matrix (signature)
Three columns of how sure (In the code only, Seen while attacking, Both checks agree) by three rows of how bad (Serious, Moderate, Minor). Cell levels: Serious = yellow / amber / red; Moderate = yellow / yellow / amber; Minor = none / none / yellow. Empty cells keep the shape in the level's quiet tint and say "none" in solid `ink-3`; filled cells take the full warning fill with a 30px/800 count and the level word. Filled cells lift on hover and open a list of their items; the selected cell gets a 3px ink outline.

### Status chips (how sure)
4px corners, 13px/700: "Both checks agree" in navy, "Seen while attacking" in blue tint, "In the code only" in violet tint. Source chips use the same blue/violet pairs.

### Cards / Containers
- **Corner Style:** 8px.
- **Background:** panel white on the ground.
- **Shadow Strategy:** resting shadow (see Elevation).
- **Border:** 1px `rule`; sections inside divide with hairlines and quiet header bars.
- **Internal Padding:** 14px 20px headers, 18px 20px bodies. App cards: 18px 20px 20px, title 23px, a warning badge top-right, flaw kinds as small tinted chips, the primary button pinned to the foot.

### Confirmed problem card
Header (plain name + technical name, severity), then fields: what an attacker could do (17.5px), the proof on a code-navy block, "where" as two linked tiles (blue "seen live" endpoint ↔ violet "found in the code" file:line, joined by a line and a round link marker), the fix, and a neutral trust line. Technical detail sits in a collapsible.

### Inputs / Fields
- **Style:** white, 1px `rule-2`, 6px, 8px 11px.
- **Focus:** 3px link-blue outline at 0 offset.
- **Mode switch:** two radio cards (40px left inset for a drawn radio); the selected one gets a navy border, inset navy ring and tint.

### Navigation
The sticky navy top bar: shield mark + "SecPlat" (21px/800), nav links in `navy-ink-2` (650) that turn white on hover; the active link gets a 3px amber underline. Right side: a "Sealed lab · practice apps only" note and the Light / Dark / Auto switch (a navy-2 well; the active option is a white chip with navy text; under 860px only icons show). Page tabs: 15.5px/700, a 3px navy underline when active.

### Watch it work (signature)
A replay of the real scan record, beat by beat: a phase tracker (Look around, Hunt for weak spots, Try passwords, Read the code, Prove it, Cross-check) with navy-filled done dots and connectors; a stage with the step's plain "why" (20px) and its outcome (blue tint = found, neutral = nothing, red tint = blocked); a tally column where the raw count stays modest in `ink-2`; at the cross-check the confirmed count becomes the 76px number in its warning level's text colour. A segmented scrubber (blue / grey / red segments) and play controls sit at the foot. Beats enter with a 0.45s rise.

### Step by step timeline
A tracked route like parcel tracking: 32px dots on a 2px spine, green when done, red tint when failed, pending blue when running, navy at the end; AI-chosen steps carry a blue "AI" tag, fallback steps an amber tint.

### Hepu panel
A 450px panel sliding in from the right with a navy header; user messages in navy, assistant messages on `tint-2` with a hairline; plain text only.

## Do's and Don'ts

### Do:
- **Do** name every warning level in words with its icon (Named Level Rule); colour only reinforces it.
- **Do** place every correlation on the 3×3 impact matrix using the engine's status for how sure and the worst linked severity for how bad.
- **Do** keep blue for "seen while attacking", violet for "found in the code" and navy for "both checks agree".
- **Do** lead with the plain-language name and follow with the technical name at 0.8em, weight 500, `ink-2`.
- **Do** put commands, traffic and proof on the code-navy surface in Atkinson Hyperlegible Mono, in both themes.
- **Do** keep the plain tabs first and the technical tabs behind the labelled divider, one click away.
- **Do** honour Light / Dark / Auto: define every colour as a token and redefine it in both dark blocks.

### Don't:
- **Don't** use a solid red, amber or yellow fill for anything that is not a warning level.
- **Don't** use green for anything but "no warnings" or a cleanly finished step; trust lines stay neutral.
- **Don't** lead a scan with KPI tiles over a severity donut; the warning level and matrix come first.
- **Don't** bring back the lab-report form (teal band, FLAG stamps, result sheets) of the retired world.
- **Don't** add uppercase tracked labels or eyebrows above headings; labels are sentence case.
- **Don't** introduce a second typeface or use mono for labels.
- **Don't** hard-code colour literals in components; every colour is a `:root` token with dark-theme values.
