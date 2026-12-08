---
version: 1
slug: "frontend-src-pages-scandetail-jsx"
primary_target: "frontend/src/pages/ScanDetail.jsx"
related_targets: ["frontend/src/pages/ScansList.jsx","frontend/src/main.jsx"]
---

# SecPlat dashboard (scans list + scan detail)

Mode: Operate. Primary moment: final-year demo/viva on a projector; daily use by the author.
Job: start a scan, follow it live, and show at a glance that correlation cuts noise.
Constraints: every existing tab/feature, Hepu, Light/Dark/Auto stay; read/trigger only over the existing API; vitest suite stays green.

## Direction contract

THESIS: A tool hit is a screening result; correlation is the confirmatory test that turns it into a diagnosis. Refuses the category default of KPI cards over a severity donut.
OWN-WORLD: Clinical laboratory result report. White report paper, deep lab teal (#0f5c66) header band, pale teal requisition and table-header tint, graphite ink, red FLAG for confirmed, amber for runtime-only, slate for source-only. Public Sans throughout with tabular figures; ruled tables, no cards-in-cards, no gradients.
STORY: The viewer sees the scan's requisition strip (what was tested, how, when), reads the result table where each vulnerability class shows screening hits, the confirmatory result and a FLAG, and understands that 106 raw hits became 2 flagged, confirmed vulnerabilities; then drills into evidence or asks Hepu.
FIRST VIEWPORT: Teal top band (SecPlat, Scans, sealed-lab note, appearance). Scan detail: title + status + Ask Hepu; requisition strip of ruled cells; counts strip with the Confirmed cell flagged; tabs; Overview opens on the Result report table (Class · Screening · Confirmatory · Endpoint ↔ source · Flag · Conf.) with the Interpretation note beside/below it.
FORM: pick card (IMPECCABLE'S PICK, rank 1 of my grounded list). seed:9510ea0609ec32cf
FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance
