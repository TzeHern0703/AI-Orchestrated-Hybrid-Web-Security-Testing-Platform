---
version: 1
slug: "frontend-src-pages-scandetail-jsx"
primary_target: "frontend/src/pages/ScanDetail.jsx"
related_targets: ["frontend/src/pages/Home.jsx","frontend/src/pages/ScansList.jsx","frontend/src/main.jsx"]
---

# SecPlat dashboard (apps home + scans list + scan detail)

Mode: Operate. Readers: non-technical viewers first (examiners, managers, anyone watching the demo), the author second.
Job: pick a practice app, start a check, follow it in plain language, and understand at a glance how worried to be and why.
Constraints: every existing tab/feature, Hepu, Light/Dark/Auto stay; read/trigger only over the existing API; vitest suite stays green.
Replaced world: "The Pathology Lab Report" (2026-12-16 redesign for a non-technical audience).

## Direction contract

THESIS: A scan is a forecast: many alerts, few warnings. Every view leads with a warning level and an impact matrix (how sure × how bad), so the problems both checks agree on sit alone in the red corner. Refuses KPI tiles over a severity donut, and the lab-report form.
OWN-WORLD: A public weather-warning service. Deep forecast navy top bar and primary buttons, white panels on a pale blue-grey ground, warning red / amber / yellow fills reserved for warning levels (the level is always named in words), clear green for "no warnings". Atkinson Hyperlegible Next throughout, its Mono for endpoints, paths and commands. Flat panels, hairline rules, 6px corners on controls and 8px on panels.
STORY: The viewer picks an app from friendly cards (what it is, what kind of flaws it has, its current warning), starts a check, watches a plain step-by-step timeline, then reads the warning, sees where every issue lands on the matrix, and reads each confirmed problem as impact, proof, "seen live ↔ found in the code", and fix. Technical tabs stay one click away.
FIRST VIEWPORT: Home: navy bar; heading "Which app should we check?"; a two-option mode switch; a grid of app cards, each with its warning badge, plain description, flaw kinds, last check and a "Check this app" button. Scan detail: crumbs; title, status, Ask Hepu; a full-width warning banner (level + plain headline); the impact matrix left and "What we found" right; then tabs.
FORM: rank 1 of my grounded list (Security forecast), chosen by the user from four presented directions. seed:72470463b5735c38 (roll run 2026-12-17 once the engine finished caching, key a8fa95b1cd268c8d89b6012d5d5416f9; the dice assigned a direction from my OWN grounded list, not a catalog challenger, so the roll confirms the shipped Security forecast choice rather than dealing a different lead. The catalog challengers it dealt — midnight transit diagram, Crouwel grid specimen, labanotation score, character-goods catalog, centre-rail reference setting, emission-line rail — were shown to the user as unused alternatives; the user kept Security forecast.)
SIGNATURE: the 3×3 impact matrix (how sure: in the code only / seen while attacking / both checks agree × how bad: minor / moderate / serious), cells shaded by warning level and labelled with counts; kept from the declined case board: each confirmed problem draws the link between its two pieces of evidence; kept from parcel tracking: the live scan reads as a step-by-step timeline.
FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance
