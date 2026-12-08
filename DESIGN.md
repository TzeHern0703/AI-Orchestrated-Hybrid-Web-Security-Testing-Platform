---
name: SecPlat
description: A clinical laboratory result report for black-box and white-box security scans.
colors:
  ground: "#eef3f3"
  paper: "#ffffff"
  tint: "#e3eff0"
  tint-2: "#f3f8f8"
  rule: "#cddbdd"
  rule-2: "#9fb6b9"
  ink: "#1c2428"
  ink-2: "#4a585e"
  ink-3: "#5f6c72"
  band: "#0f5c66"
  band-2: "#0a4a52"
  band-ink: "#ffffff"
  band-ink-2: "#c4e2e5"
  teal: "#0d5761"
  teal-fill: "#0f5c66"
  teal-ink: "#ffffff"
  flag: "#b0102c"
  flag-bg: "#fbe8eb"
  flag-ink: "#ffffff"
  amber: "#885600"
  amber-bg: "#fbefd6"
  slate: "#44546a"
  slate-bg: "#eaeef2"
  ok: "#1b6a44"
  ok-bg: "#e2f2ea"
  bb: "#0d5761"
  bb-bg: "#e3eff0"
  wb: "#5a3f8c"
  wb-bg: "#efeaf7"
  track: "#e2eaeb"
  sev-critical: "#7f0a1f"
  sev-high: "#b0102c"
  sev-medium: "#c07a0c"
  sev-low: "#5d7f8b"
  sev-info: "#b3c3c6"
  log-bg: "#0f1a1c"
  log-line: "#223236"
  log-ink: "#d4e2e3"
  log-dim: "#7d9396"
  ground-dark: "#0b1214"
  paper-dark: "#121c1f"
  tint-dark: "#183034"
  tint-2-dark: "#142326"
  rule-dark: "#25393d"
  rule-2-dark: "#3b565b"
  ink-dark: "#e2ebec"
  ink-2-dark: "#a9bbbe"
  ink-3-dark: "#93a7aa"
  band-dark: "#0b3f46"
  band-2-dark: "#08333a"
  band-ink-dark: "#f2fafa"
  band-ink-2-dark: "#a8d3d8"
  teal-dark: "#6cc3cd"
  teal-fill-dark: "#1c7f8b"
  flag-dark: "#ff7d90"
  flag-bg-dark: "#3b1820"
  flag-ink-dark: "#2a0710"
  amber-dark: "#f0b552"
  amber-bg-dark: "#33270f"
  slate-dark: "#b1bfcf"
  slate-bg-dark: "#1d2a33"
  ok-dark: "#63d39f"
  ok-bg-dark: "#11291f"
  bb-dark: "#6cc3cd"
  bb-bg-dark: "#163236"
  wb-dark: "#c3a8f0"
  wb-bg-dark: "#251d36"
  track-dark: "#1c2c30"
  sev-critical-dark: "#ff5a73"
  sev-high-dark: "#ff7d90"
  sev-medium-dark: "#f0b552"
  sev-low-dark: "#7fa7b3"
  sev-info-dark: "#45585c"
  log-bg-dark: "#081012"
  log-line-dark: "#1a292c"
typography:
  display:
    fontFamily: "Public Sans, system-ui, Segoe UI, sans-serif"
    fontSize: "34px"
    fontWeight: 800
    lineHeight: 1.05
    letterSpacing: "-0.02em"
    fontFeature: "tnum"
  display-flagged:
    fontFamily: "Public Sans, system-ui, Segoe UI, sans-serif"
    fontSize: "52px"
    fontWeight: 800
    lineHeight: 1.05
    letterSpacing: "-0.02em"
    fontFeature: "tnum"
  headline:
    fontFamily: "Public Sans, system-ui, Segoe UI, sans-serif"
    fontSize: "30px"
    fontWeight: 800
    lineHeight: 1.15
    letterSpacing: "-0.015em"
  title:
    fontFamily: "Public Sans, system-ui, Segoe UI, sans-serif"
    fontSize: "17px"
    fontWeight: 750
    lineHeight: 1.3
  body:
    fontFamily: "Public Sans, system-ui, Segoe UI, sans-serif"
    fontSize: "15.5px"
    fontWeight: 400
    lineHeight: 1.55
    fontFeature: "tnum"
  table:
    fontFamily: "Public Sans, system-ui, Segoe UI, sans-serif"
    fontSize: "14.5px"
    fontWeight: 400
    lineHeight: 1.55
  label:
    fontFamily: "Public Sans, system-ui, Segoe UI, sans-serif"
    fontSize: "12px"
    fontWeight: 700
    letterSpacing: "0.06em"
  stamp:
    fontFamily: "Public Sans, system-ui, Segoe UI, sans-serif"
    fontSize: "12px"
    fontWeight: 800
    letterSpacing: "0.07em"
  mono:
    fontFamily: "ui-monospace, Cascadia Mono, Consolas, SF Mono, Menlo, monospace"
    fontSize: "13px"
    fontWeight: 400
    lineHeight: 1.45
rounded:
  hairline: "2px"
  stamp: "3px"
  control: "4px"
  bubble: "6px"
spacing:
  xs: "4px"
  sm: "8px"
  md: "12px"
  lg: "20px"
  xl: "28px"
components:
  band:
    backgroundColor: "{colors.band}"
    textColor: "{colors.band-ink}"
    height: "58px"
    padding: "0 28px"
  button-primary:
    backgroundColor: "{colors.teal-fill}"
    textColor: "{colors.teal-ink}"
    rounded: "{rounded.control}"
    padding: "8px 15px"
  button-primary-hover:
    backgroundColor: "{colors.band-2}"
    textColor: "{colors.teal-ink}"
  button-ghost:
    backgroundColor: "{colors.paper}"
    textColor: "{colors.teal}"
    rounded: "{rounded.control}"
    padding: "6px 12px"
  button-ghost-hover:
    backgroundColor: "{colors.tint}"
  input:
    backgroundColor: "{colors.paper}"
    textColor: "{colors.ink}"
    rounded: "{rounded.control}"
    padding: "7px 10px"
  tab:
    textColor: "{colors.ink-2}"
    padding: "10px 16px"
  tab-active:
    backgroundColor: "{colors.band}"
    textColor: "{colors.band-ink}"
  sheet:
    backgroundColor: "{colors.paper}"
    textColor: "{colors.ink}"
  section-header:
    backgroundColor: "{colors.tint-2}"
    typography: "{typography.title}"
    padding: "11px 20px"
  table-header:
    backgroundColor: "{colors.tint}"
    textColor: "{colors.ink-2}"
    typography: "{typography.label}"
    padding: "10px 12px"
  flag-confirmed:
    backgroundColor: "{colors.flag}"
    textColor: "{colors.flag-ink}"
    typography: "{typography.stamp}"
    rounded: "{rounded.stamp}"
    padding: "3px 9px"
  flag-runtime-only:
    backgroundColor: "{colors.amber-bg}"
    textColor: "{colors.amber}"
    typography: "{typography.stamp}"
    rounded: "{rounded.stamp}"
    padding: "3px 9px"
  flag-source-only:
    backgroundColor: "{colors.slate-bg}"
    textColor: "{colors.slate}"
    typography: "{typography.stamp}"
    rounded: "{rounded.stamp}"
    padding: "3px 9px"
  counts-cell-flagged:
    backgroundColor: "{colors.flag-bg}"
    textColor: "{colors.flag}"
    typography: "{typography.display-flagged}"
    padding: "14px 18px"
  evidence-chip:
    textColor: "{colors.ink}"
    rounded: "{rounded.stamp}"
    padding: "1px 7px"
  live-log:
    backgroundColor: "{colors.log-bg}"
    textColor: "{colors.log-ink}"
    typography: "{typography.mono}"
    rounded: "{rounded.control}"
    padding: "12px 16px"
  hepu-message-user:
    backgroundColor: "{colors.teal-fill}"
    textColor: "{colors.teal-ink}"
    rounded: "{rounded.bubble}"
    padding: "10px 13px"
  hepu-message-assistant:
    backgroundColor: "{colors.tint-2}"
    textColor: "{colors.ink}"
    rounded: "{rounded.bubble}"
    padding: "10px 13px"
---

# Design System: SecPlat

## Overview

**Creative North Star: "The Pathology Lab Report"**

A tool hit is a screening result; correlation is the confirmatory test that turns it into a diagnosis. SecPlat therefore looks like a clinical laboratory result report, not a security console: white report paper on a pale teal-grey ground, a deep lab-teal requisition band across the top, graphite ink, ruled tables with uppercase column headers, and a single red FLAG stamp reserved for results that both sides confirmed. Amber marks runtime-only results and slate marks source-only ones, the way a lab report separates abnormal, borderline and unremarkable.

The page reads top to bottom like a report: requisition strip (what was tested, how, when), counts strip with the confirmed cell flagged, the collection log of tools in order, then report sheets whose sections are separated by ruled header bars. Density is that of a printed form: compact rows, tabular figures, generous only where a number must read from across a room (the counts strip). One sans family, Public Sans, carries everything; monospace appears only where the content is literally code, paths or commands.

The world rejects the generic security-tool costume: no glass, no neon on black, no bracketed hacker styling, no gradients, no KPI cards floating over a severity donut. The only dark surface is the live log, because it is a command log printout.

**Key Characteristics:**
- One paper sheet per report block; sections divided by ruled tinted header bars, never nested cards.
- Ruled tables with a 2px band-teal underline beneath uppercase headers.
- FLAG stamps are text first (CONFIRMED / RUNTIME ONLY / SOURCE ONLY); colour only reinforces.
- Tabular figures everywhere; key numbers big, labels small and uppercase.
- Square-ish corners (2 to 4px) throughout; nothing pill-round except status dots.
- Light and dark themes share one token set; Auto follows the system.

## Colors

A clinical palette: one deep lab teal for structure and action, one red reserved for confirmation, amber and slate for the two unconfirmed outcomes, all on cool white paper.

### Primary
- **Lab Teal Band** (band / teal-fill): the requisition band, active tab, primary buttons, the 2px rule under table headers and the top rule of the requisition strip. Structure and action, never status.
- **Lab Teal Ink** (teal): links, ghost-button text, focus outline, selected radio, endpoint locators. Lightens to a readable aqua in dark mode.

### Secondary
- **Confirmation Red** (flag, flag-bg, flag-ink): the CONFIRMED stamp, the flagged counts cell, confirmed result rows (flag-bg at 55%), the confirmed segment of the false-positive bar, error states. Also the high-severity hue.
- **Runtime Amber** (amber, amber-bg): RUNTIME ONLY stamps, running/queued status, the in-progress banner, 4xx traffic counts.
- **Source Slate** (slate, slate-bg): SOURCE ONLY stamps, neutral counts and low/info severity chips.

### Tertiary
- **Black-box Teal / White-box Violet** (bb, bb-bg / wb, wb-bg): the two evidence sides in source chips and the correlation graph's endpoint and source boxes. Violet appears nowhere else.
- **Clear Green** (ok, ok-bg): DONE status, done tool runs, Hepu ready state, 2xx traffic.
- **Severity ramp** (sev-critical through sev-info): severity bar fills and keys only.

### Neutral
- **Report Ground** (ground): page background behind the sheets.
- **Report Paper** (paper): sheets, strips, drawer, Hepu panel, inputs.
- **Requisition Tint** (tint, tint-2): table headers and hovered controls (tint); section header bars, drawer head, evidence blocks, row hover (tint-2).
- **Rules** (rule, rule-2): hairline dividers (rule); control borders and scrollbar (rule-2).
- **Graphite Ink** (ink, ink-2, ink-3): body text, secondary text, tertiary labels (requisition dt, step numbers).
- **Track** (track): empty bar tracks.
- **Log Printout** (log-bg, log-line, log-ink, log-dim): the live console, command blocks and wire log; dark in both themes. Every colour inside the printout (step heads, markers, status lines, source/severity chips, the wire log) is a `--log-*` token in the shared set, never a raw hex; markers are stroke icons from the one icon set (`pulse`, `corner`, `check`, `cross`), never text glyphs.

### Named Rules
**The One Red Rule.** Red means confirmed (or a failure/high severity that must stop the eye). Never use it for decoration, emphasis or branding.

**The Text Carries State Rule.** Every status shows as words (CONFIRMED, RUNTIME ONLY, SOURCE ONLY, DONE, FAILED) or an SVG icon with an accessible label; colour only reinforces. A projector or a colour-blind viewer must lose nothing.

**The Teal Is Structure Rule.** Lab teal draws the band, rules and actions. It never encodes a finding's status.

## Typography

**Display Font:** Public Sans (variable 100 to 900, self-hosted woff2, with system-ui, Segoe UI fallback)
**Body Font:** Public Sans
**Label/Mono Font:** ui-monospace, Cascadia Mono, Consolas, SF Mono, Menlo

**Character:** A plain, governmental sans that reads like a printed clinical form; heavy weights (750 to 850) for headings and numbers, uppercase tracked labels for column and field names.

### Hierarchy
- **Display** (800, 34px, 1.05, -0.02em): counts strip values. The flagged Confirmed value grows to 52px.
- **Headline** (800, 30px, 1.15; 25px under 860px): page title, e.g. "OWASP Juice Shop: result report".
- **Title** (750, 17px, 1.3): section header bars inside a sheet. h3 is 15px/750.
- **Body** (400, 15.5px, 1.55, tabular-nums): running text; the interpretation note is 16px capped at 72ch. Tables run at 14.5px.
- **Label** (700, 11.5 to 12px, 0.06 to 0.07em, uppercase): table headers, requisition field names, drawer h4, sign-off.
- **Stamp** (800, 12px, 0.07em, uppercase): FLAG stamps and status pills (pills 12.5px/750).
- **Mono** (400, 12.5 to 13px): endpoints, file:line locators, commands, evidence, raw output, the live log.

### Named Rules
**The Tabular Figures Rule.** `font-variant-numeric: tabular-nums` is set on body; every count, confidence and duration aligns in columns. Numbers right-align in tables (`.num`).

**The Mono Means Literal Rule.** Monospace only for things a machine produced or reads: endpoints, paths, commands, payloads. Never for labels or decoration.

## Layout

A single centred column, max-width 1280px, side padding 28px (16px under 860px), page top 26px, bottom 90px. The band is sticky, 58px tall, and wraps under 860px.

Scan detail order: crumbs, page head (title + lead left, status pill + Ask Hepu right), requisition strip (6 ruled cells; 3 under 1100px; 2 under 860px), counts strip (1.25fr + 4 cells; 2 columns under 1100px with the flagged cell spanning both), collection log (horizontal ordered run, scrolls sideways), tabs on a 2px band rule, one help line, then report sheets stacked 20px apart.

Scans list: a 380px requisition form beside the history sheet; stacks under 1100px.

Inside a sheet, section header bars pad 11px 20px and bodies 18px 20px 20px; paired sections sit in a two-column grid split by a vertical rule (one column under 860px). The spacing rhythm is 4 / 8 / 12 / 20 / 28px. Under 860px the result report table restacks into a grid per row: class, flag and confidence on line one, locators below; the correlation graph gives way to a plain list.

When Hepu is open on screens 1320px or wider, the page gains 480px right padding so the report stays visible beside the panel.

## Elevation & Depth

Flat paper on a tinted ground. Depth comes from ruled borders and tonal header bars, not shadows. Exactly one ambient shadow lifts each report sheet off the ground; overlays (evidence drawer, Hepu) add a scrim or a soft edge shadow because they sit above the page.

### Shadow Vocabulary
- **Sheet lift** (`box-shadow: 0 1px 2px rgba(15,50,56,.06), 0 6px 18px rgba(15,50,56,.06)`; dark: `0 1px 2px rgba(0,0,0,.3), 0 6px 20px rgba(0,0,0,.25)`): report sheets only.
- **Band underline** (`box-shadow: 0 1px 0 var(--band-2)`): the sticky band's bottom edge.
- **Primary hover** (`box-shadow: 0 2px 6px rgba(10,60,66,.2)`): primary button hover only.
- **Panel edge** (`box-shadow: -8px 0 30px rgba(6,30,34,.14)`): the Hepu slide-in panel.
- **Drawer scrim** (`background: rgba(6,26,30,.45)`): behind the evidence drawer.

### Named Rules
**The One Sheet Rule.** A sheet is the only raised surface. Sections inside it are divided by rules and tinted header bars, never by further raised boxes.

## Shapes

Corners are nearly square, as on printed forms: 2px on bar tracks and fills, 3px on stamps, pills, chips and code, 4px on buttons, inputs, tabs (top corners), the log and the band's theme switch, 6px only on Hepu chat bubbles. Sheets, strips and the collection log have square corners. Circles appear only for radio dots, the pulse dot and typing dots. Borders are 1px hairlines (`rule`); heavier rules are structural and full-width: the 3px band rule atop the requisition strip, the 2px band rule under table headers, tabs and the sign-off, and the 3px band edge where the drawer and Hepu panel meet the page.

## Components

### Band (navigation)
The requisition band: full-width lab teal, sticky. Brand "SecPlat" with an SVG shield mark (850, 20px), nav links in band-ink-2 with a 3px band-ink underline when active, a "Sealed lab" note listing targets, and the Light / Dark / Auto switch (a band-2 trough with the active option inverted to band-ink on band).

### Requisition strip
A `dl` of six ruled cells on paper with a 3px band rule across the top: Scan (mono id), Target, Mode, Collected, Reported, Tools run. Field names are uppercase labels in ink-3; values 700 weight.

### Counts strip
Five ruled cells: Confirmed (flagged), Findings, Runtime only, Source only, Requests on the wire. Each cell is a big Display number, a 700 label and a muted hint. The Confirmed cell is flagged with flag-bg and a 2px inset flag ring, its number in red at 52px; the label still says "Confirmed vulnerabilities".

### Collection log (pipeline flow)
An ordered list of tools as ruled cells: step number, SVG status icon with an accessible label (check / cross / clock) plus tool name, then "N found · Ns". Failed cells take flag-bg; running cells amber-bg. A trailing "next · waiting" cell while the scan runs.

### Tabs
Text tabs on a 2px band rule; the active tab fills band teal with band-ink text, top corners 4px. A single help line below names what the tab shows.

### Report sheet and sections
One paper sheet with a hairline border and the sheet lift. Each section has a tint-2 header bar (Title left, muted caption right) over a padded body; consecutive sections are separated by a hairline. A sheet may end with a sign-off line on a 2px band rule ("End of report").

### Result report table and FLAG stamps
The signature component. Columns: Class · Runtime evidence · Source evidence · Endpoint ↔ source line · Flag · Conf. Evidence cells hold small outlined tool chips (open the evidence drawer; dashed once seen) or "none". Locators are mono, two lines: endpoint, then "↔ file:line" or "no source match". Confirmed rows tint with flag-bg and colour the class red. Rows sort confirmed, runtime only, source only, then by confidence; the first 10 show with a "Show all" ghost button.
- **CONFIRMED:** solid red stamp, flag-ink text, SVG flag icon.
- **RUNTIME ONLY:** amber-bg with amber text and a 1px inset amber ring.
- **SOURCE ONLY:** slate-bg with slate text and a 1px inset rule-2 ring.

### Reference-range line
A muted 13px line under the result table on a hairline: "**Reference ranges** (rule-based...): confirmed 0.85–0.95 · runtime only 0.40–0.70 · source only 0.30." It is the lab report's normal-range footnote for the confidence column.

### Buttons and inputs
- **Primary:** teal-fill, 700 weight, 4px corners, 8px 15px; hover darkens to band-2 with a small shadow. Large variant 11px 22px at 16px.
- **Ghost:** paper with a rule-2 border and teal text; hover tint with a teal border.
- **Inputs / selects:** paper, 1px rule-2 border, 4px corners, 7px 10px. Focus is a 2.5px teal outline (offset 0 on fields, 2px elsewhere).
- **Choice list (new-scan form):** a bordered stack of radio rows; the selected row tints and its ring fills teal.

### Evidence drawer
Slides in from the right (min(600px, 94vw)) over a teal-black scrim, paper with a 3px band edge. Tint-2 head with the finding title and a close icon button; body of key/value rows (100px label column, hairline-ruled), then evidence and raw output in tint-2 mono blocks capped at 340px.

### Hepu panel
The consultant's desk: a fixed right panel (min(450px, 100vw)), paper with a 3px band edge and the panel-edge shadow, slides in on a 0.3s ease-out. Head: a square teal "H" avatar, name, status line (amber warming, green ready, red error). User messages are teal-fill bubbles on the right; assistant answers are tint-2 bubbles with a hairline, rendered as plain text. Suggested questions are outlined teal chip buttons. The input row is a textarea plus primary button above a muted footnote.

### Live log
The collection log printout, dark in both themes: log-bg, 4px corners, mono 13px at 1.65, max 600px with a sticky head ("collection log · model · target"). Each step: step heading with a source tag (ai teal, fallback amber, pipeline grey), the model's reasoning in italic, the chosen action, the exact `$` commands, an outcome line with an SVG check or cross, captured request count, and notable hits with small severity tags. New steps fade up 3px; a blinking cursor shows while running.

### Status pills and chips
Uppercase 12.5px/750 pills on 3px corners: DONE (ok), FAILED (flag), RUNNING / QUEUED (amber, with a pulsing dot), default slate. Severity chips and source chips (blackbox teal, whitebox violet) are small 3px-corner tags.

## Do's and Don'ts

### Do:
- **Do** put every status in words (CONFIRMED, RUNTIME ONLY, SOURCE ONLY, DONE, FAILED) and use colour only to reinforce it.
- **Do** keep one paper sheet per report block and divide it with tinted section header bars and hairline rules.
- **Do** use ruled tables with uppercase 12px tracked headers on tint over a 2px band rule, and right-aligned tabular numbers.
- **Do** reserve red (flag) for confirmation and genuine failures; the confirmed counts cell and CONFIRMED stamps are the loudest things on the page.
- **Do** use the shared SVG icon set (24px grid, 2px stroke, round caps) for every icon, with an accessible label when it carries state.
- **Do** define every colour as a token on `:root` and redefine it for dark under both `prefers-color-scheme: dark` (guarded by `:not([data-theme="light"])`) and `[data-theme="dark"]`.
- **Do** keep corners between 2px and 4px; 6px only for chat bubbles.
- **Do** honour `prefers-reduced-motion`; motion is limited to short fades, slide-ins and the running pulse.

### Don't:
- **Don't** convey state by colour alone: no coloured dots, bars or row tints without a word beside them.
- **Don't** use coloured side-stripes (a thick left or right border) as an accent on cards, rows, alerts or list items. Full-width structural rules (the band rule atop the requisition strip, under table headers) and the band edge of full-height overlay panels are the only heavy borders.
- **Don't** use text glyphs or emoji as icons; draw icons from the SVG set.
- **Don't** nest cards in cards; a sheet's sections are rules and header bars, never raised boxes inside raised boxes.
- **Don't** use glassmorphism, neon on black, gradients, or bracketed hacker or sci-fi styling.
- **Don't** colour status with lab teal; teal is structure and action only.
