"""The console's one stylesheet, held as text in the package so that an installed copy serves
it without a data file. No script, no outside resource."""

CSS = r'''/* CodeGuardian console. One sheet, no script, no outside resource.
   Read at a desk by day, in a tab beside the cloud consoles, by someone who owns the systems
   and is not a security specialist. So: body text at a reading size, plain words first, the
   exact IDs one step down. One blue belongs to the console itself (the top band, links, the
   numbers of the list). Every other colour carries a state, and every state has a word
   beside its colour. A dashed border always means "no answer", never "clean". */

:root {
  color-scheme: light dark;
  --bg: oklch(0.995 0.002 245);
  --panel: oklch(0.965 0.006 245);
  --line: oklch(0.89 0.008 245);
  --line-strong: oklch(0.62 0.012 245);
  --ink: oklch(0.22 0.02 250);
  --ink-2: oklch(0.42 0.02 250);
  --brand: oklch(0.31 0.085 250);
  --brand-ink: oklch(0.98 0.005 245);
  --brand-dim: oklch(0.84 0.03 245);
  --link: oklch(0.44 0.15 252);
  --link-bg: oklch(0.955 0.02 250);

  --crit-bg: oklch(0.55 0.21 26);   --crit-ink: oklch(1 0 0);
  --bad-bg: oklch(0.96 0.03 26);    --bad-ink: oklch(0.46 0.19 26);   --bad-line: oklch(0.58 0.19 26);
  --high-bg: oklch(0.94 0.06 55);   --high-ink: oklch(0.42 0.13 48);  --high-line: oklch(0.60 0.14 55);
  --med-bg: oklch(0.95 0.07 95);    --med-ink: oklch(0.40 0.09 90);   --med-line: oklch(0.60 0.11 95);
  --ok-bg: oklch(0.96 0.03 155);    --ok-ink: oklch(0.40 0.11 155);   --ok-line: oklch(0.58 0.12 155);
  --ne-bg: oklch(0.96 0.02 295);    --ne-ink: oklch(0.42 0.16 295);   --ne-line: oklch(0.56 0.16 295);

  /* Faces the reader's own system holds; nothing is fetched. Headings are set in the system's
     text serif (New York on Apple systems, Charter or Georgia elsewhere), body in its interface
     sans, and only IDs, times and names from the environment in its monospace. */
  --serif: ui-serif, "New York", "Iowan Old Style", Charter, "Bitstream Charter", "Sitka Text", Cambria, Georgia, serif;
  --sans: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI Variable Text", "Segoe UI", system-ui, Roboto, "Helvetica Neue", sans-serif;
  --mono: ui-monospace, "SF Mono", SFMono-Regular, "Cascadia Mono", Menlo, Consolas, "Liberation Mono", monospace;

  /* The scale at the browser's default size: 13, 14, 15, 16 (body), 18, 21 and 30px. */
  --t-chip: 0.6875rem;
  --t-small: 0.875rem;
  --t-data: 0.875rem;
  --t-lead: 1.1875rem;
  --t-h2: 1.5rem;
  --t-h1: 2.5rem;
  --prose: 68ch;
  --z-sticky: 10;
  --z-skip: 20;
}

@media (prefers-color-scheme: dark) {
  :root {
    --bg: oklch(0.17 0.012 250);
    --panel: oklch(0.21 0.016 250);
    --line: oklch(0.31 0.018 250);
    --line-strong: oklch(0.58 0.02 250);
    --ink: oklch(0.94 0.006 245);
    --ink-2: oklch(0.75 0.012 245);
    --brand: oklch(0.25 0.06 250);
    --brand-ink: oklch(0.96 0.006 245);
    --brand-dim: oklch(0.78 0.03 245);
    --link: oklch(0.80 0.10 248);
    --link-bg: oklch(0.25 0.04 250);

    --crit-bg: oklch(0.60 0.21 26);  --crit-ink: oklch(0.13 0 0);
    --bad-bg: oklch(0.25 0.06 26);   --bad-ink: oklch(0.80 0.13 26);   --bad-line: oklch(0.62 0.17 26);
    --high-bg: oklch(0.26 0.05 55);  --high-ink: oklch(0.83 0.12 60);  --high-line: oklch(0.62 0.12 55);
    --med-bg: oklch(0.26 0.04 95);   --med-ink: oklch(0.85 0.11 95);   --med-line: oklch(0.62 0.10 95);
    --ok-bg: oklch(0.24 0.04 155);   --ok-ink: oklch(0.82 0.12 155);   --ok-line: oklch(0.60 0.11 155);
    --ne-bg: oklch(0.25 0.05 295);   --ne-ink: oklch(0.82 0.11 295);   --ne-line: oklch(0.64 0.14 295);
  }
}

* { box-sizing: border-box; }

html { font: 100%/1.6 var(--sans); font-kerning: normal; font-optical-sizing: auto; text-rendering: optimizeLegibility; -webkit-font-smoothing: antialiased; -moz-osx-font-smoothing: grayscale; background: var(--bg); color: var(--ink); -webkit-text-size-adjust: 100%; }
body { margin: 0; min-height: 100vh; display: flex; flex-direction: column; }

a { color: var(--link); text-decoration: underline; text-decoration-color: color-mix(in oklch, var(--link) 45%, transparent); text-underline-offset: 3px; }
a:hover { text-decoration-color: var(--link); }
:focus-visible { outline: 3px solid var(--link); outline-offset: 2px; border-radius: 3px; }

.vh { position: absolute; width: 1px; height: 1px; margin: -1px; padding: 0; overflow: hidden; clip-path: inset(50%); white-space: nowrap; border: 0; }
.skip { position: absolute; left: 8px; top: -4rem; z-index: var(--z-skip); padding: 6px 12px; background: var(--ink); color: var(--bg); border-radius: 3px; text-decoration: none; }
.skip:focus { top: 8px; }

.mono, time, pre { font-family: var(--mono); font-size: var(--t-data); }
.mono { overflow-wrap: break-word; }
td > a.mono, td > span.mono, th .mono { white-space: nowrap; }
.muted { color: var(--ink-2); }
.small, .small .mono, .small time { font-size: var(--t-small); }
.nw { white-space: nowrap; }
time { white-space: nowrap; font-variant-numeric: tabular-nums; }
/* On a window of 1200px or less the date may stand over the time in a table cell, so a wide
   table gives the room to its names. On a wider window a time stays on one line. */
@media (max-width: 1200px) { td time { white-space: normal; } }
time .date, time .clock { white-space: nowrap; }
time .date { color: var(--ink-2); }

/* --- frame: the top bar and the source strip stay in view together, where the window is wide
   enough for the strip to take two lines at most. The scroll offset allows for both. --- */

.frame { background: var(--bg); }
@media (min-width: 900px) {
  html { scroll-padding-top: 9rem; }
  .frame { position: sticky; top: 0; z-index: var(--z-sticky); }
}
.top {
  display: flex; align-items: center; gap: 4px 28px; flex-wrap: wrap;
  padding: 0 28px; min-height: 56px;
  background: var(--brand); color: var(--brand-ink);
}
.top a { color: inherit; }
.top :focus-visible { outline-color: var(--brand-ink); }
.mark { display: inline-flex; align-items: center; gap: 10px; font-family: var(--serif); font-size: 1.25rem; font-weight: 600; letter-spacing: -0.012em; text-decoration: none; min-height: 32px; }
.lamp { width: 14px; height: 14px; border-radius: 50%; flex: none; }
.lamp-ok { background: var(--ok-line); border: 2px solid var(--ok-ink); }
/* Every source current, one covered in part: a solid ring. A source that did not run: a dashed one. */
.lamp-part { background: transparent; border: 2px solid var(--ne-ink); }
.lamp-gaps { background: transparent; border: 2px dashed var(--ne-ink); }
/* On the band the lamp keeps its three shapes and takes the band's own light ink, so it is seen there. */
.top .lamp-ok { background: oklch(0.80 0.16 155); border-color: var(--brand-ink); }
.top .lamp-part, .top .lamp-gaps { border-color: var(--brand-ink); }
.tabs { display: flex; flex-wrap: wrap; gap: 4px; align-items: center; }
.tabs a { display: flex; align-items: center; padding: 0 14px; min-height: 36px; border-radius: 18px; text-decoration: none; font-size: 0.9375rem; font-weight: 500; letter-spacing: 0.005em; color: var(--brand-dim); transition: background-color 140ms ease-out, color 140ms ease-out; }
.tabs a:hover { color: var(--brand-ink); background: color-mix(in oklch, var(--brand-ink) 14%, transparent); }
.tabs a[aria-current="page"] { color: var(--brand); background: var(--brand-ink); font-weight: 650; }
.where { margin-left: auto; display: flex; align-items: center; gap: 8px; flex-wrap: wrap; font-size: var(--t-small); padding: 6px 0; color: var(--brand-dim); }
.where .chip, .where .muted, .where time .date { color: var(--brand-dim); border-color: var(--brand-dim); }
.where .mono, .where time { color: var(--brand-ink); }
.where .mono, .where time { font-size: var(--t-small); }

.strip { display: flex; flex-wrap: wrap; align-items: center; gap: 0 16px; background: var(--panel); border-bottom: 1px solid var(--line); padding: 2px 28px; font-size: var(--t-small); }
.strip ul { display: flex; flex-wrap: wrap; gap: 0; margin: 0; padding: 0; list-style: none; }
.strip li { display: inline-flex; align-items: center; gap: 7px; padding: 5px 12px 5px 0; margin-right: 12px; border-right: 1px solid var(--line); }
.strip li:last-child { border-right: 0; }
.strip .mono { font-size: var(--t-small); }
.strip > a { margin-left: auto; padding: 5px 0; }

main { flex: 1; width: 100%; max-width: 1240px; margin: 0 auto; padding: 36px 28px 72px; }
footer { border-top: 1px solid var(--line); padding: 16px 28px; color: var(--ink-2); font-size: var(--t-small); }
footer p { margin: 0 0 6px; }
.legend { margin-top: 8px; gap: 6px 16px; color: var(--ink); }
.legend .lamp { display: inline-block; vertical-align: middle; }
.crumbs { font-size: var(--t-small); color: var(--ink-2); margin-bottom: 6px; }

h1 { font-family: var(--serif); font-size: var(--t-h1); line-height: 1.12; font-weight: 600; letter-spacing: -0.018em; margin: 0 0 18px; max-width: 24ch; text-wrap: balance; }
h2 { font-family: var(--serif); font-size: var(--t-h2); line-height: 1.25; font-weight: 600; letter-spacing: -0.012em; margin: 0 0 8px; text-wrap: balance; }
h3 { font-family: var(--serif); font-size: 1.3125rem; line-height: 1.3; font-weight: 600; letter-spacing: -0.008em; margin: 0; text-wrap: balance; }
section { margin-top: 44px; padding-top: 20px; border-top: 1px solid var(--line); }
section > h2 + .lede { margin-top: -4px; }
p { margin: 0 0 10px; max-width: var(--prose); text-wrap: pretty; }
.lede { color: var(--ink-2); }
/* A dashed border is kept for what the model could not answer; an empty list is a plain box. */
.empty { color: var(--ink-2); padding: 10px 12px; border: 1px solid var(--line); background: var(--panel); border-radius: 3px; max-width: var(--prose); }
.badges { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 14px; }

/* What the model does not cover, said before anything it does. */
.coverage { padding: 9px 12px; background: var(--ne-bg); border: 1px dashed var(--ne-line); border-radius: 3px; max-width: var(--prose); margin-bottom: 16px; }
/* The same statement at a lower weight: no fill and no frame, for a model whose sources all ran. */
.coverage-note { max-width: var(--prose); margin: 0 0 16px; color: var(--ink-2); }
.coverage-note a { color: var(--ink); }
.coverage .mono { font-size: var(--t-data); }
/* A name in the line stays whole where the window can hold it. */
.coverage .mono, .coverage-note .mono, .qualifier .mono { white-space: nowrap; }
.qualifier { margin: 8px 0 6px; }

/* --- chips: a word in a box, the colour second --- */

.chip, .tag { font-family: var(--sans); font-size: var(--t-chip); font-weight: 600; letter-spacing: 0.06em; text-transform: uppercase; white-space: nowrap; }
.chip {
  display: inline-block; padding: 1px 7px; line-height: 1.55; border: 1px solid var(--line-strong); border-radius: 4px;
  color: var(--ink-2); background: transparent; vertical-align: baseline;
}
.chip-plain, .chip-sev-low { color: var(--ink-2); }
.chip-sev-critical { background: var(--crit-bg); color: var(--crit-ink); border-color: var(--crit-bg); font-weight: 600; }
.chip-sev-high { background: var(--high-bg); color: var(--high-ink); border-color: var(--high-line); }
.chip-sev-medium { background: var(--med-bg); color: var(--med-ink); border-color: var(--med-line); }
.chip-src-ok, .chip-gate-closed { background: var(--ok-bg); color: var(--ok-ink); border-color: var(--ok-line); }
.chip-src-failed, .chip-gate-open, .chip-verdict-none { background: var(--bad-bg); color: var(--bad-ink); border-color: var(--bad-line); }
/* No answer: the last run failed, or the question cannot be answered. Dashed, like not evaluated. */
.chip-src-failed, .chip-verdict-none { border-style: dashed; }
/* ok, but covered in part: the word and the green edge stay, the fill goes. */
.chip-src-ok-part { color: var(--ok-ink); border-color: var(--ok-line); }
.chip-noteval, .chip-src-never-run, .chip-src-stale, .chip-src-not-current, .chip-gate-not-evaluated {
  background: var(--ne-bg); color: var(--ne-ink); border: 1px dashed var(--ne-line);
}
/* Covered in part: the source did answer, so the border is solid, as the lamp's ring is. */
.chip-part { background: var(--ne-bg); color: var(--ne-ink); border: 1px solid var(--ne-line); }
.chip-st-open { color: var(--ink); border-color: var(--ink); }
/* What kind of finding: a quiet filled word, sans, so it is not taken for a state. */
.chip-kind { border-color: transparent; background: var(--panel); color: var(--ink-2); }
.chip-st-resolved, .chip-st-closed { color: var(--ink-2); border-color: var(--line-strong); }
.chip-new { color: var(--bg); background: var(--ink); border-color: var(--ink); font-weight: 600; }

/* A tag names an entity's type: a filled label with no border, so it is not taken for a state. */
.tag { display: inline-block; margin-right: 2px; padding: 0 6px; line-height: 1.6; font-size: 0.75rem; font-weight: 500; letter-spacing: 0.01em; text-transform: none; border-radius: 2px; background: var(--panel); color: var(--ink-2); }
td .tag, .facts .tag { background: color-mix(in oklch, var(--ink) 9%, var(--bg)); }
.ent { text-decoration: none; display: inline; }
/* A name never breaks inside itself. In a table cell its type tag may sit on the line above it,
   so that two columns of long names still fit; in a path line the two stay together. */
.ent .mono { overflow-wrap: normal; white-space: nowrap; }
.pathline .ent { white-space: nowrap; }
/* In the timeline, with two columns of long names, a name may go on to a second line after a
   colon or a slash on a window of 1200px or less. Each piece between those is kept whole. */
.ent .mono.soft > span { white-space: nowrap; }
.ent .mono.soft wbr { display: none; }
@media (max-width: 1200px) {
  .ent .mono.soft { white-space: normal; }
  .ent .mono.soft wbr { display: inline; }
}
dl.kv dd .ent .mono { white-space: normal; overflow-wrap: anywhere; }
a.ent { color: var(--ink); }
a.ent .mono { text-decoration: underline; text-decoration-color: var(--line-strong); text-underline-offset: 3px; }
a.ent:hover .mono { text-decoration-color: var(--ink); }

/* --- tables --- */

/* A table that is wider than the page scrolls sideways. A soft edge shows on the side that has more;
   the two covers move with the content and hide the edge at either end. */
.scroll {
  overflow-x: auto;
  background:
    linear-gradient(to right, var(--bg) 40%, transparent) left / 28px 100% no-repeat local,
    linear-gradient(to left, var(--bg) 40%, transparent) right / 28px 100% no-repeat local,
    linear-gradient(to right, color-mix(in oklch, var(--ink) 22%, transparent), transparent) left / 12px 100% no-repeat scroll,
    linear-gradient(to left, color-mix(in oklch, var(--ink) 22%, transparent), transparent) right / 12px 100% no-repeat scroll;
}
.scroll:focus-visible { outline-offset: 4px; }
/* A scroll region clips what it holds. A link in the first column sits on the region's left edge,
   so its focus ring is drawn inside the link's box and is seen whole. */
.scroll td:first-child a:focus-visible, .scroll th:first-child a:focus-visible { outline-offset: -2px; }
table { border-collapse: collapse; width: 100%; font-size: var(--t-data); }
th, td { text-align: left; vertical-align: top; padding: 10px 14px 10px 0; border-bottom: 1px solid var(--line); }
thead th { font-weight: 500; color: var(--ink-2); border-bottom-color: var(--line-strong); white-space: nowrap; font-size: var(--t-small); }
thead th a { display: inline-block; min-height: 24px; text-decoration-style: dotted; }
thead th[aria-sort] a { color: var(--ink); font-weight: 650; text-decoration-style: solid; text-decoration-color: var(--ink); }
tbody th { font-weight: 500; }
td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; font-family: var(--mono); padding-right: 16px; }
.matrix { width: auto; min-width: 420px; }
.matrix th, .matrix td { padding: 3px 14px 3px 0; vertical-align: middle; }
.matrix td a, .matrix td > span { display: inline-block; min-width: 32px; min-height: 24px; padding: 2px 6px; line-height: 20px; text-align: right; }
.matrix td.total, .matrix th:last-child { border-left: 1px solid var(--line); padding-left: 10px; font-weight: 600; }
.title { font-weight: 600; }
tbody tr:hover { background: var(--link-bg); }
.pathline { display: flex; flex-wrap: wrap; align-items: center; gap: 3px 6px; margin-top: 4px; }
.arrow { color: var(--ink-2); }
.val .mono { overflow-wrap: anywhere; }
.ua { min-width: 30ch; max-width: 44ch; }
/* Free text that someone in the environment chose: a label's value, a client's user agent. It is set
   in the data face, a step down from the console's own words, between marks the stylesheet draws.
   The marks are not part of the text, so a copy of it is the text alone. */
.env { font-family: var(--mono); color: var(--ink-2); overflow-wrap: anywhere; }
.env::before { content: "\201C"; }
.env::after { content: "\201D"; }

/* Rows that are not a whole answer sit inside a dashed frame, under their verdict. */
.incomplete { padding: 4px 12px; border: 1px dashed var(--ne-line); border-radius: 3px; }
/* An empty list under a verdict that is not "answer": dashed, like every mark for no answer. */
.empty.unanswered { border: 1px dashed var(--ne-line); background: var(--ne-bg); color: var(--ink); }

ul.plain, ul.notes { margin: 0; padding: 0; list-style: none; }
ul.plain li + li { margin-top: 2px; }
ul.notes li { padding: 6px 0 6px 16px; border-bottom: 1px solid var(--line); position: relative; max-width: var(--prose); overflow-wrap: break-word; }
ul.notes li::before { content: "\2013"; position: absolute; left: 0; color: var(--ink-2); }
ul.notes li:last-child { border-bottom: 0; }

dl.kv { display: grid; grid-template-columns: max-content 1fr; gap: 3px 16px; margin: 0; }
dl.kv dt { color: var(--ink-2); }
dl.kv dd { margin: 0; min-width: 0; overflow-wrap: anywhere; }
dl.facts { padding: 12px 14px; background: var(--panel); border: 1px solid var(--line); border-radius: 3px; max-width: 96ch; }

details summary { cursor: pointer; color: var(--ink-2); min-height: 24px; }
details[open] summary { margin-bottom: 4px; }

/* --- the path: read down, as a trace --- */

.ladder { list-style: none; margin: 4px 0 0; padding: 0; max-width: 104ch; }
.ladder > li { display: grid; grid-template-columns: 30px 1fr; column-gap: 12px; }
.hop { align-items: start; padding: 2px 0; }
.hop-n {
  width: 30px; height: 30px; display: grid; place-items: center; font-family: var(--mono); font-size: var(--t-data); font-weight: 600;
  color: var(--brand-ink); background: var(--brand); border-radius: 50%;
}
.hop > div { padding-top: 4px; min-width: 0; }
.link { position: relative; padding: 6px 0; }
.link::before { content: ""; grid-column: 1; grid-row: 1 / span 20; justify-self: center; width: 1px; background: var(--ink); margin: -6px 0; }
.link > * { grid-column: 2; min-width: 0; }
.link-head { display: flex; flex-wrap: wrap; align-items: baseline; gap: 4px 10px; }
.link .why, .link dl, .link > div + div { margin-top: 4px; }
.dir { color: var(--ink-2); }
.verb { font-weight: 600; }
.why { color: var(--ink); max-width: var(--prose); overflow-wrap: break-word; }
.why.muted { color: var(--ink-2); }
.gone .ent .mono, .gone .verb { color: var(--ink-2); }
.link.gone::before { background: repeating-linear-gradient(to bottom, var(--line-strong) 0 4px, transparent 4px 8px); }

/* --- forms --- */

.filters { display: flex; flex-wrap: wrap; align-items: end; gap: 10px 14px; padding: 10px 12px; background: var(--panel); border: 1px solid var(--line); border-radius: 3px; margin-bottom: 12px; }
label { display: grid; gap: 2px; }
label > span { font-size: 0.8125rem; font-weight: 500; color: var(--ink-2); }
select, input[type="search"], textarea {
  font: inherit; color: var(--ink); background: var(--bg); border: 1px solid var(--line-strong); border-radius: 3px; padding: 4px 8px; min-height: 32px;
}
textarea { width: 100%; resize: vertical; font-family: var(--sans); }
select:hover, input:hover, textarea:hover { border-color: var(--ink); }
button {
  font: inherit; font-weight: 600; min-height: 36px; padding: 4px 18px; border-radius: 18px; cursor: pointer;
  color: var(--brand-ink); background: var(--link); border: 1px solid var(--link);
  transition: opacity 120ms ease-out;
}
@media (prefers-color-scheme: dark) { button { color: var(--bg); } }
button:hover { opacity: 0.86; }
button:active { opacity: 0.72; }
.reset { align-self: center; color: var(--ink-2); padding: 4px 0; }
.ask { display: grid; gap: 10px; max-width: var(--prose); justify-items: start; }
.ask label { width: 100%; }

pre { margin: 6px 0; padding: 10px 12px; background: var(--panel); border: 1px solid var(--line); border-radius: 3px; overflow-x: auto; line-height: 1.5; max-width: 104ch; }
/* The prompt is drawn, not written, so a copied command starts at the command. */
code.cmd { display: block; font: inherit; }
code.cmd::before { content: "$ "; color: var(--ink-2); user-select: none; }
.steps { margin: 0; padding-left: 22px; max-width: 104ch; }
.steps > li { padding: 8px 0; border-bottom: 1px solid var(--line); }
.steps > li:last-child { border-bottom: 0; }
.because { margin: 3px 0; }
.because ul { margin-top: 2px; }
.caution { margin: 8px 0 4px; padding: 7px 10px; border: 1px solid var(--ink); border-radius: 3px; }

/* --- start here: the list to work down --- */

.lead { font-family: var(--serif); font-size: 1.3125rem; line-height: 1.45; letter-spacing: -0.005em; max-width: 46ch; margin: 0 0 24px; color: var(--ink-2); }
.lead.unanswered { padding: 12px 16px; border: 1px dashed var(--ne-line); background: var(--ne-bg); border-radius: 6px; }
/* Something may be happening now: a whole frame and a tint, with the word "incident" first. */
.alarm { padding: 14px 18px; border: 1px solid var(--bad-line); background: var(--bad-bg); border-radius: 6px; max-width: var(--prose); }
.alarm b { color: var(--bad-ink); }

/* The numbers are the order to work in, so they are drawn large; a rule's findings are one step. */
.fixes { list-style: none; margin: 18px 0 0; padding: 0; counter-reset: fix; max-width: 86ch; }
.fix { counter-increment: fix; display: grid; grid-template-columns: 3.25rem minmax(0, 1fr); column-gap: 18px; padding: 22px 0; border-bottom: 1px solid var(--line); }
.fix:first-child { padding-top: 6px; }
.fix:last-child { border-bottom: 0; }
.fix::before {
  content: counter(fix); grid-row: 1 / span 6; align-self: start;
  width: 3.25rem; height: 3.25rem; display: grid; place-items: center; border-radius: 50%;
  font-family: var(--serif); font-size: 1.5rem; font-weight: 500; font-variant-numeric: lining-nums; color: var(--link); background: transparent; border: 1.5px solid var(--link);
}
.fix > * { grid-column: 2; }
.fix h3 a { color: var(--ink); text-decoration-color: transparent; }
.fix h3 a:hover { color: var(--link); text-decoration-color: var(--link); }
.fix p { margin: 8px 0 0; }
.fix .marks { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; margin-top: 6px; }
.fix .do { padding: 12px 16px; background: var(--link-bg); border-radius: 6px; }
.fix .do b { font-weight: 650; }
.fix p { max-width: 62ch; }
.where-list { display: flex; flex-wrap: wrap; gap: 4px 14px; align-items: baseline; margin-top: 12px; }
.where-list ul { display: flex; flex-wrap: wrap; gap: 6px 10px; }
.where-list ul.plain li + li { margin-top: 0; }
.label { font-size: var(--t-chip); font-weight: 600; letter-spacing: 0.06em; text-transform: uppercase; color: var(--ink-2); }
.place { display: inline-block; padding: 3px 10px; border: 1px solid var(--line); border-radius: 14px; text-decoration: none; color: var(--ink); background: var(--bg); transition: border-color 140ms ease-out, background-color 140ms ease-out; }
.place:hover { border-color: var(--link); background: var(--link-bg); }
.place b { font-weight: 600; overflow-wrap: anywhere; }
.rule-ref { font-size: var(--t-small); color: var(--ink-2); }
.rule-ref a { color: var(--ink-2); }
.more { margin-top: 14px; }
.tally { margin-top: 44px; padding-top: 20px; border-top: 1px solid var(--line); color: var(--ink-2); max-width: none; }

.checked { list-style: none; margin: 12px 0 0; padding: 0; max-width: 86ch; }
.checked li { display: grid; grid-template-columns: 13rem max-content minmax(0, 1fr); gap: 2px 14px; align-items: baseline; padding: 10px 0; border-bottom: 1px solid var(--line); }
.checked li:last-child { border-bottom: 0; }
.checked .src-name { font-weight: 600; }
.checked .small { grid-column: 1 / -1; }
@media (max-width: 720px) { .checked li { grid-template-columns: 1fr; } }

/* --- a finding in plain words, above its evidence --- */

.explain { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 8px 40px; max-width: 104ch; margin: 6px 0 8px; }
.explain .rule-says { grid-column: 1 / -1; max-width: none; color: var(--ink-2); margin-bottom: 10px; }
.explain h2 { font-size: 1.3125rem; }
.explain p { max-width: 52ch; }
h2.evidence { margin-top: 36px; padding-top: 20px; border-top: 1px solid var(--line); }

@media (max-width: 720px) {
  .coverage .mono, .coverage-note .mono, .qualifier .mono { white-space: normal; overflow-wrap: anywhere; }
  /* On a narrow window a long name outside a table may break, so the page itself never scrolls sideways.
     A table keeps names whole and scrolls in its own region. */
  .ent .mono, .pathline .ent { white-space: normal; overflow-wrap: anywhere; }
  td .ent .mono { white-space: nowrap; overflow-wrap: normal; }
  .top { padding: 6px 14px; }
  .strip { padding: 2px 14px; }
  .fix { grid-template-columns: 2.5rem minmax(0, 1fr); column-gap: 12px; }
  .fix::before { width: 2.5rem; height: 2.5rem; font-size: 1.125rem; }
  .strip > a { margin-left: 0; }
  main { padding: 16px 14px 40px; }
  .where { margin-left: 0; }
  dl.kv { grid-template-columns: 1fr; }
  dl.kv dt { margin-top: 6px; }
}

@media (prefers-reduced-motion: reduce) {
  * { transition: none !important; }
}

@media print {
  .frame { position: static; }
  .skip, .filters, .ask button { display: none; }
}
'''
