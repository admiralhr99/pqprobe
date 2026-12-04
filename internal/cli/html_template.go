package cli

// htmlTemplate is the page of the HTML report. Colours follow one rule: a status
// colour marks a state and always comes with an icon and a label, text wears the
// ink colours, and the meters fill from the accent through warning to danger.
const htmlTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="referrer" content="no-referrer">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>pqprobe report</title>
<style>
:root {
  color-scheme: light dark;
  --page: #f9f9f9; --surface: #ffffff; --ink: #191919; --ink2: #666666;
  --hair: #e7e7e7; --ring: rgba(11, 11, 11, 0.10);
  --accent: #257de0; --accent-track: #cce3fd;
  --good: #0aac23; --warning: #fbb315; --critical: #dc3c3d; --neutral: #757575;
  --sans: system-ui, -apple-system, "Segoe UI", sans-serif;
  --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}
@media (prefers-color-scheme: dark) {
  :root {
    --page: #0b0b0b; --surface: #191919; --ink: #efefef; --ink2: #9c9c9c;
    --hair: #303030; --ring: rgba(255, 255, 255, 0.10);
    --accent: #338ced; --accent-track: #0e3d7e; --neutral: #8c8c8c;
  }
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--page); color: var(--ink); font: 14px/1.5 var(--sans); }
main { max-width: 1080px; margin: 0 auto; padding: 24px 16px 48px; }
h1 { font-size: 22px; font-weight: 600; margin: 0; }
h2 { font-size: 16px; font-weight: 600; margin: 0; overflow-wrap: anywhere; }
.sub, .meta, .evid, .snote, .req { color: var(--ink2); }
.sub { margin: 4px 0 20px; }
.vh { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }
section.top { margin-bottom: 28px; }
.pq, .pass { --c: var(--good); }
.partial, .warn { --c: var(--warning); }
.classical, .fail { --c: var(--critical); }
.unknown { --c: var(--neutral); }
.info { --c: var(--accent); }
.split { display: flex; gap: 2px; height: 8px; border-radius: 999px; overflow: hidden; background: var(--surface); margin-bottom: 12px; }
.split > span { flex-basis: 0; flex-shrink: 1; background: var(--c); }
.tiles { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; }
.tile { background: var(--surface); border: 1px solid var(--ring); border-radius: 12px; padding: 12px 16px; }
.tlabel { display: flex; align-items: center; gap: 8px; color: var(--ink2); font-size: 13px; }
.sw { width: 10px; height: 10px; border-radius: 50%; background: var(--c); flex: none; }
.tvalue { font-size: 32px; font-weight: 600; line-height: 1.2; margin-top: 4px; }
.req { margin: 12px 0 0; }
.card { background: var(--surface); border: 1px solid var(--ring); border-radius: 12px; padding: 16px; margin-bottom: 16px; }
.rh { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start; gap: 8px 12px; }
.svc { color: var(--ink2); font-weight: 500; margin-right: 6px; text-transform: uppercase; font-size: 12px; letter-spacing: 0.04em; }
.meta { display: flex; flex-wrap: wrap; gap: 4px 20px; margin: 8px 0 12px; font-size: 13px; }
.meta b { font-weight: 500; color: var(--ink); }
.badge { display: inline-flex; align-items: center; gap: 6px; padding: 2px 10px; border-radius: 999px; font-weight: 600; font-size: 12.5px; white-space: nowrap;
  background: color-mix(in srgb, var(--c) 16%, var(--surface)); color: var(--ink); }
.badge .ic { color: var(--c); font-weight: 700; }
.scroll { overflow-x: auto; }
table { border-collapse: collapse; width: 100%; }
th { text-align: left; font-weight: 500; color: var(--ink2); font-size: 12.5px; padding: 6px 8px; border-bottom: 1px solid var(--hair); }
td { padding: 8px; vertical-align: top; border-bottom: 1px solid var(--hair); }
tr:last-child td { border-bottom: 0; }
td.num { font-variant-numeric: tabular-nums; white-space: nowrap; }
code, pre { font-family: var(--mono); font-size: 12.5px; }
td.id code { overflow-wrap: anywhere; }
.subj { color: var(--ink2); font-size: 12.5px; overflow-wrap: anywhere; }
.title { font-weight: 500; overflow-wrap: anywhere; }
.detail, .evid { font-size: 13px; overflow-wrap: anywhere; }
.evid { font-size: 12.5px; }
.blk { margin-top: 6px; }
.blabel { color: var(--ink2); font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; }
pre { margin: 2px 0 0; padding: 8px 10px; background: var(--page); border-radius: 8px; white-space: pre-wrap; overflow-wrap: anywhere; }
.score { margin: 4px 0 16px; padding: 12px 0; border-top: 1px solid var(--hair); border-bottom: 1px solid var(--hair); }
.shead { display: flex; align-items: baseline; gap: 12px; margin-bottom: 8px; }
.sfig { font-size: 28px; font-weight: 600; }
.smax { font-size: 16px; font-weight: 400; color: var(--ink2); }
.grade { color: var(--ink2); }
.meter { display: block; height: 8px; border-radius: 999px; background: var(--track); }
.meter > span { display: block; height: 100%; border-radius: 999px; background: var(--fill); }
.lv-ok { --fill: var(--accent); --track: var(--accent-track); }
.lv-warn { --fill: var(--warning); --track: color-mix(in srgb, var(--warning) 25%, var(--surface)); }
.lv-bad { --fill: var(--critical); --track: color-mix(in srgb, var(--critical) 20%, var(--surface)); }
.parts { list-style: none; margin: 14px 0 0; padding: 0; display: grid; gap: 10px; }
.parts li { display: grid; grid-template-columns: minmax(110px, 200px) 1fr 56px; gap: 4px 12px; align-items: center; }
.pfig { text-align: right; font-variant-numeric: tabular-nums; }
.pdetail { grid-column: 2 / -1; color: var(--ink2); font-size: 12.5px; overflow-wrap: anywhere; }
.snote { margin: 8px 0 0; font-size: 12.5px; }
table.res { min-width: 540px; }
@media (max-width: 560px) {
  .parts li { grid-template-columns: 1fr auto; }
  .parts li > :first-child { grid-column: 1; grid-row: 1; }
  .parts li > .pfig { grid-column: 2; grid-row: 1; }
  .parts li > .meter { grid-column: 1 / -1; grid-row: 2; }
  .pdetail { grid-column: 1 / -1; grid-row: 3; }
}
.notes { margin: 12px 0 0; padding-left: 20px; color: var(--ink2); font-size: 13px; }
a { color: var(--accent); }
@media print {
  body { background: #fff; color: #000; }
  .card, .tile { break-inside: avoid; }
}
@media (forced-colors: active) {
  .badge { border: 1px solid CanvasText; }
  .sw, .split > span, .meter > span { background: CanvasText; }
  .meter { border: 1px solid CanvasText; }
}
</style>
</head>
<body>
<main>
<header>
<h1>pqprobe report</h1>
<p class="sub">{{.Total}} {{if eq .Total 1}}target{{else}}targets{{end}} · generated {{.Generated}} · pqprobe {{.Version}}</p>
</header>

<section class="top" aria-labelledby="sum-h">
<h2 class="vh" id="sum-h">Summary</h2>
{{if .Bar}}{{if gt .Total 1}}<div class="split" role="img" aria-label="{{.BarLabel}}">{{range .Bar}}<span class="{{.Glyph.Class}}" style="flex-grow:{{.Count}}"></span>{{end}}</div>{{end}}{{end}}
<div class="tiles">
{{range .Tiles}}<div class="tile {{.Glyph.Class}}"><div class="tlabel"><span class="sw" aria-hidden="true"></span>{{.Glyph.Label}}</div><div class="tvalue">{{.Value}}</div></div>
{{end}}</div>
{{with .Require}}<p class="req">--require: {{.Pass}} pass, {{.Fail}} fail, {{.Unknown}} unknown</p>{{end}}
</section>

{{if .Reports}}<section class="top" aria-labelledby="idx-h">
<h2 id="idx-h">Targets</h2>
<div class="scroll"><table>
<thead><tr><th>Target</th><th>Service</th><th>Posture</th><th>Mode</th><th>Score</th></tr></thead>
<tbody>
{{range .Reports}}<tr><td><a href="#r{{.N}}">{{.Target}}</a>{{if .IP}} <span class="subj">{{.IP}}</span>{{end}}</td><td>{{.Service}}{{if .StartTLS}} <span class="subj">starttls {{.StartTLS}}</span>{{end}}</td><td><span class="badge {{.Posture.Class}}"><span class="ic" aria-hidden="true">{{.Posture.Icon}}</span>{{.Posture.Label}}</span></td><td>{{.Mode}}</td><td class="num">{{if .Score}}{{.Score.Total}}/{{.Score.Max}} {{.Score.Grade}}{{end}}</td></tr>
{{end}}</tbody>
</table></div>
</section>
{{end}}
{{range .Reports}}<article class="card" id="r{{.N}}" aria-label="{{.Service}} {{.Target}}">
<div class="rh">
<h2><span class="svc">{{.Service}}</span>{{.Target}}</h2>
<span class="badge {{.Posture.Class}}"><span class="ic" aria-hidden="true">{{.Posture.Icon}}</span>{{.Posture.Label}}</span>
</div>
<div class="meta">{{if .IP}}<span>address <b>{{.IP}}</b></span>{{end}}{{if .StartTLS}}<span>starttls <b>{{.StartTLS}}</b></span>{{end}}{{if .Mode}}<span>mode <b>{{.Mode}}</b></span>{{end}}{{if .Fallback}}<span>fallback <b>{{.Fallback}}</b></span>{{end}}{{if .Auth}}<span>authentication <b>{{.Auth}}</b></span>{{end}}{{if .Require}}<span>require <b>{{.Require}}</b></span>{{end}}</div>
{{with .Score}}<div class="score" role="group" aria-label="Score">
<div class="shead"><span class="sfig">{{.Total}}<span class="smax">/{{.Max}}</span></span><span class="grade">Grade {{.Grade}}</span></div>
<span class="meter lv-{{.Level}}" role="meter" aria-valuemin="0" aria-valuemax="{{.Max}}" aria-valuenow="{{.Total}}" aria-label="Score {{.Total}} of {{.Max}}"><span style="width:{{.Pct}}%"></span></span>
<ul class="parts">
{{range .Parts}}<li><span>{{.Name}}</span><span class="meter lv-{{.Level}}" role="meter" aria-valuemin="0" aria-valuemax="{{.Max}}" aria-valuenow="{{.Points}}" aria-label="{{.Name}} {{.Points}} of {{.Max}}"><span style="width:{{.Pct}}%"></span></span><span class="pfig">{{.Points}}/{{.Max}}</span>{{if .Detail}}<span class="pdetail">{{.Detail}}</span>{{end}}</li>
{{end}}</ul>
{{range .Notes}}<p class="snote">{{.}}</p>
{{end}}</div>
{{end}}{{if .Results}}<div class="scroll"><table class="res">
<thead><tr><th>Status</th><th>Check</th><th>Result</th></tr></thead>
<tbody>
{{range .Results}}<tr><td><span class="badge {{.Glyph.Class}}"><span class="ic" aria-hidden="true">{{.Glyph.Icon}}</span>{{.Glyph.Label}}</span></td><td class="id"><code>{{.ID}}</code>{{if .Subject}}<div class="subj">{{.Subject}}</div>{{end}}</td><td><div class="title">{{.Title}}</div>{{if .Detail}}<div class="detail">{{.Detail}}</div>{{end}}{{if or .Evidence .Policy}}<div class="evid">{{if .Evidence}}evidence: {{.Evidence}}{{end}}{{if and .Evidence .Policy}} · {{end}}{{if .Policy}}policy: {{.Policy}}{{end}}</div>{{end}}{{if .Fix}}<div class="blk"><span class="blabel">Fix</span><pre>{{.Fix}}</pre></div>{{end}}{{if .Raw}}<div class="blk"><span class="blabel">Raw</span><pre>{{.Raw}}</pre></div>{{end}}</td></tr>
{{end}}</tbody>
</table></div>
{{end}}{{if .Notes}}<ul class="notes">
{{range .Notes}}<li>{{.}}</li>
{{end}}</ul>
{{end}}</article>
{{end}}</main>
</body>
</html>
`
