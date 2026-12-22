"""Builds the detailed English security report as a styled PDF (WeasyPrint).

    python docs/report/build_pdf.py        (inside the pdfgen container, cwd = repo root)
Output: livrables/HelpDesk_Security_Report.pdf
"""
import html
import re
from pathlib import Path

from weasyprint import HTML

ROOT = Path(__file__).resolve().parents[2]
EV = ROOT / "docs" / "evidence"
SS = EV / "screenshots"
OUT = ROOT / "livrables" / "HelpDesk_Security_Report.pdf"
REPO = "https://gitlab.com/zouaghi.wadii69/helpdesk-devsecops"
TEAM = "Team SecureShift"
MEMBERS = ["Wadii Zouaghi", "Ahmed Zrelli"]

esc = html.escape
_fig = 0


def md(text):
    """Tiny inline markup: **bold**, `code`."""
    t = esc(text)
    t = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", t)
    t = re.sub(r"`(.+?)`", r"<code>\1</code>", t)
    return t


def p(text, cls=""):
    return f'<p class="{cls}">{md(text)}</p>'


def ul(items, cls=""):
    return f'<ul class="{cls}">' + "".join(f"<li>{md(i)}</li>" for i in items) + "</ul>"


def table(head, rows, widths=None, cls=""):
    cols = "".join(f'<col style="width:{w}%">' for w in widths) if widths else ""
    th = "".join(f"<th>{md(h)}</th>" for h in head) if head else ""
    body = "".join("<tr>" + "".join(f"<td>{c if str(c).startswith('<') else md(str(c))}</td>" for c in r) + "</tr>" for r in rows)
    thead = f"<thead><tr>{th}</tr></thead>" if th else ""
    return f'<table class="{cls}"><colgroup>{cols}</colgroup>{thead}<tbody>{body}</tbody></table>'


def code(text, title=None, lang=""):
    head = f'<div class="code-title">{esc(title)}</div>' if title else ""
    return f'<div class="code {lang}">{head}<pre>{esc(text)}</pre></div>'


def callout(text, kind="info", title=None):
    t = f"<strong>{esc(title)}</strong> " if title else ""
    return f'<div class="callout {kind}">{t}{md(text)}</div>'


def figure(name, caption, width="86%"):
    global _fig
    _fig += 1
    path = SS / name
    if not path.exists():
        return f'<p class="missing">[missing screenshot {esc(name)}]</p>'
    return (f'<figure><img src="{path.as_uri()}" style="width:{width}">'
            f'<figcaption><span>Figure {_fig}</span> {md(caption)}</figcaption></figure>')


def badge(text, kind):
    return f'<span class="badge {kind}">{esc(text)}</span>'


def evidence(name):
    f = EV / name
    return f.read_text(encoding="utf-8-sig").splitlines() if f.exists() else []


def section(num, title, anchor, body):
    return (f'<section class="chapter" id="{anchor}"><h1 data-title="{num} · {esc(title)}"><span class="num">{num}</span>{esc(title)}</h1>'
            f'{body}</section>')


# --------------------------------------------------------------------------- data
drill = evidence("09-exercice-incident.txt")


def drill_time(pattern):
    for line in drill:
        if re.search(pattern, line):
            return line[:8]
    return "—"


t_attack = drill_time(r"\[ATTAQUE\]")
t_alert_seen = drill_time(r"ALERTE HelpdeskInjectionAttempt")
m = next((re.search(r"depuis \S+ (\d+:\d+:\d+) (AM|PM)", l) for l in drill if "ALERTE" in l), None)
t_fired = "—"
if m:
    h, mi, s = map(int, m.group(1).split(":"))
    if m.group(2) == "PM" and h != 12:
        h += 12
    t_fired = f"{(h + 1) % 24:02d}:{mi:02d}:{s:02d}"  # alert timestamps are UTC, local time is UTC+1
t_contained = drill_time(r"\[CONTENIR\] nouveau Secret")
t_cookie = drill_time(r"\[CONTENIR\] l'ancien cookie")
t_erad = drill_time(r"\[ÉRADIQUER\] \d")
t_recov = drill_time(r"\[RÉTABLIR\]")
n_events = next((re.search(r"(\d+) événements", l).group(1) for l in drill if "événements de sécurité" in l), "—")

k8s = evidence("08-kubernetes.txt")
kyverno_denial = next((l.strip() for l in k8s if "denied the request" in l), "")
psa_denial = next((l.strip() for l in k8s if 'pods "bad-pod" is forbidden' in l), "")

log_sample = [l for l in evidence("03-journaux-structures.txt") if l.startswith("{")][:3]

# --------------------------------------------------------------------------- SVG diagrams
ARCH_SVG = """
<svg viewBox="0 0 760 330" xmlns="http://www.w3.org/2000/svg" font-family="Inter, DejaVu Sans" font-size="11">
 <defs><marker id="a" markerWidth="9" markerHeight="9" refX="8" refY="4.5" orient="auto"><path d="M0,0 L9,4.5 L0,9 z" fill="#334155"/></marker></defs>
 <rect x="8" y="120" width="98" height="56" rx="8" fill="#f1f5f9" stroke="#94a3b8"/>
 <text x="57" y="144" text-anchor="middle" font-weight="700">Browser</text>
 <text x="57" y="160" text-anchor="middle" fill="#475569" font-size="9.5">user · agent · admin</text>
 <rect x="140" y="14" width="612" height="306" rx="12" fill="#f8fafc" stroke="#1e3a8a" stroke-dasharray="5 4"/>
 <text x="154" y="34" font-weight="700" fill="#1e3a8a">kind cluster “devsecops” · Calico CNI</text>
 <rect x="156" y="48" width="380" height="258" rx="10" fill="#eef2ff" stroke="#6366f1"/>
 <text x="170" y="68" font-weight="700" fill="#4338ca">namespace helpdesk</text>
 <text x="170" y="83" fill="#4338ca" font-size="9.5">PSA restricted · NetworkPolicy default-deny · Kyverno Deny</text>
 <rect x="172" y="122" width="92" height="52" rx="8" fill="#fff" stroke="#6366f1"/>
 <text x="218" y="144" text-anchor="middle" font-weight="700">Service</text>
 <text x="218" y="160" text-anchor="middle" fill="#475569" font-size="9.5">NodePort 30080</text>
 <rect x="284" y="104" width="134" height="88" rx="8" fill="#fff" stroke="#16a34a" stroke-width="1.6"/>
 <text x="351" y="126" text-anchor="middle" font-weight="700">helpdesk-app</text>
 <text x="351" y="142" text-anchor="middle" fill="#475569" font-size="9.5">distroless · uid 65532</text>
 <text x="351" y="156" text-anchor="middle" fill="#475569" font-size="9.5">read-only FS · drop ALL</text>
 <text x="351" y="172" text-anchor="middle" fill="#475569" font-size="9.5">:5000 http · :9100 metrics</text>
 <rect x="284" y="226" width="134" height="62" rx="8" fill="#fff" stroke="#16a34a" stroke-width="1.6"/>
 <text x="351" y="250" text-anchor="middle" font-weight="700">helpdesk-db</text>
 <text x="351" y="266" text-anchor="middle" fill="#475569" font-size="9.5">PostgreSQL 16 · uid 999</text>
 <text x="351" y="280" text-anchor="middle" fill="#475569" font-size="9.5">PVC · :5432</text>
 <rect x="436" y="226" width="92" height="62" rx="8" fill="#fff7ed" stroke="#ea580c"/>
 <text x="482" y="250" text-anchor="middle" font-weight="700">Secrets</text>
 <text x="482" y="266" text-anchor="middle" fill="#475569" font-size="9.5">random, created</text>
 <text x="482" y="280" text-anchor="middle" fill="#475569" font-size="9.5">at deploy time</text>
 <rect x="556" y="48" width="184" height="118" rx="10" fill="#ecfdf5" stroke="#059669"/>
 <text x="570" y="68" font-weight="700" fill="#047857">namespace monitoring</text>
 <text x="570" y="90" fill="#334155">Prometheus</text>
 <text x="570" y="108" fill="#334155">Alertmanager → alerts</text>
 <text x="570" y="126" fill="#334155">Grafana → dashboard</text>
 <rect x="556" y="182" width="184" height="58" rx="10" fill="#fef2f2" stroke="#dc2626"/>
 <text x="570" y="202" font-weight="700" fill="#b91c1c">namespace kyverno</text>
 <text x="570" y="222" fill="#334155">admission webhook (Deny)</text>
 <rect x="556" y="252" width="184" height="54" rx="10" fill="#f1f5f9" stroke="#64748b"/>
 <text x="570" y="272" font-weight="700" fill="#334155">kube-system</text>
 <text x="570" y="290" fill="#334155">CoreDNS · Calico</text>
 <line x1="106" y1="148" x2="170" y2="148" stroke="#334155" stroke-width="1.6" marker-end="url(#a)"/>
 <text x="111" y="140" fill="#475569" font-size="9">:8088</text>
 <line x1="264" y1="148" x2="282" y2="148" stroke="#334155" stroke-width="1.6" marker-end="url(#a)"/>
 <line x1="351" y1="192" x2="351" y2="224" stroke="#334155" stroke-width="1.6" marker-end="url(#a)"/>
 <text x="354" y="212" fill="#475569" font-size="9">5432 only</text>
 <line x1="556" y1="110" x2="420" y2="160" stroke="#059669" stroke-width="1.4" stroke-dasharray="4 3" marker-end="url(#a)"/>
 <text x="452" y="128" fill="#047857" font-size="9">scrape :9100</text>
 <line x1="436" y1="257" x2="420" y2="257" stroke="#ea580c" stroke-width="1.2" marker-end="url(#a)"/>
 <line x1="436" y1="240" x2="418" y2="180" stroke="#ea580c" stroke-width="1.2" marker-end="url(#a)"/>
</svg>"""

PIPE_SVG = """
<svg viewBox="0 0 760 196" xmlns="http://www.w3.org/2000/svg" font-family="Inter, DejaVu Sans" font-size="10.5">
 <defs><marker id="b" markerWidth="9" markerHeight="9" refX="8" refY="4.5" orient="auto"><path d="M0,0 L9,4.5 L0,9 z" fill="#334155"/></marker></defs>
 <g>
  <rect x="6" y="10" width="214" height="176" rx="10" fill="#eff6ff" stroke="#2563eb"/>
  <text x="18" y="32" font-weight="700" fill="#1d4ed8">1 · static_security</text>
  <text x="18" y="48" fill="#475569" font-size="9">4 parallel jobs, each one blocks</text>
  <rect x="18" y="58" width="190" height="26" rx="6" fill="#fff" stroke="#93c5fd"/><text x="28" y="75">SAST · Semgrep</text>
  <rect x="18" y="90" width="190" height="26" rx="6" fill="#fff" stroke="#93c5fd"/><text x="28" y="107">SCA · Trivy fs</text>
  <rect x="18" y="122" width="190" height="26" rx="6" fill="#fff" stroke="#93c5fd"/><text x="28" y="139">Secrets · Gitleaks (full history)</text>
  <rect x="18" y="154" width="190" height="26" rx="6" fill="#fff" stroke="#93c5fd"/><text x="28" y="171">IaC · Trivy config</text>
 </g>
 <line x1="222" y1="98" x2="252" y2="98" stroke="#334155" stroke-width="1.6" marker-end="url(#b)"/>
 <rect x="254" y="58" width="146" height="80" rx="10" fill="#f8fafc" stroke="#64748b"/>
 <text x="266" y="80" font-weight="700" fill="#334155">2 · build</text>
 <text x="266" y="100" fill="#475569">docker build</text>
 <text x="266" y="116" fill="#475569">push → registry</text>
 <line x1="402" y1="98" x2="432" y2="98" stroke="#334155" stroke-width="1.6" marker-end="url(#b)"/>
 <rect x="434" y="58" width="146" height="80" rx="10" fill="#fff7ed" stroke="#ea580c"/>
 <text x="446" y="80" font-weight="700" fill="#c2410c">3 · image_security</text>
 <text x="446" y="100" fill="#475569">Trivy image</text>
 <text x="446" y="116" fill="#475569">CVE · secrets · root</text>
 <line x1="582" y1="98" x2="612" y2="98" stroke="#334155" stroke-width="1.6" marker-end="url(#b)"/>
 <rect x="614" y="40" width="140" height="116" rx="10" fill="#ecfdf5" stroke="#059669"/>
 <text x="626" y="62" font-weight="700" fill="#047857">4 · dynamic_test</text>
 <text x="626" y="82" fill="#475569">ephemeral env:</text>
 <text x="626" y="97" fill="#475569">PostgreSQL + app</text>
 <text x="626" y="117" fill="#475569">ZAP authenticated</text>
 <text x="626" y="132" fill="#475569">full scan → gate</text>
</svg>"""

# --------------------------------------------------------------------------- CSS
CSS = r"""
@page {
  size: A4; margin: 24mm 18mm 20mm 18mm;
  @top-left { content: string(chapter); font: 600 7.5pt Inter; color: #64748b; padding-bottom: 3mm; }
  @top-right { content: "HelpDesk · DevSecOps Security Report"; font: 7.5pt Inter; color: #94a3b8; padding-bottom: 3mm; }
  @bottom-left { content: "Team SecureShift"; font: 7.5pt Inter; color: #94a3b8; }
  @bottom-right { content: counter(page) " / " counter(pages); font: 600 7.5pt Inter; color: #1e3a8a; }
}
@page cover { margin: 0; @top-left { content: none } @top-right { content: none }
  @bottom-left { content: none } @bottom-right { content: none } }
@page front { @top-left { content: none } @top-right { content: none } }

html { font-family: Inter, "DejaVu Sans", sans-serif; font-size: 9.6pt; line-height: 1.55; color: #1f2937; }
body { margin: 0; }
strong { color: #0f172a; }
code { font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace; font-size: 8.2pt;
       background: #eef2ff; color: #3730a3; padding: 0.5pt 3pt; border-radius: 3pt; }

/* ---------------- cover ---------------- */
.cover { page: cover; width: 210mm; height: 297mm; position: relative; color: #e2e8f0;
  background: linear-gradient(160deg, #0b1437 0%, #12245e 55%, #1d4ed8 100%); overflow: hidden; }
.cover .grid { position: absolute; inset: 0; opacity: .10;
  background-image: linear-gradient(#ffffff 1px, transparent 1px), linear-gradient(90deg, #ffffff 1px, transparent 1px);
  background-size: 12mm 12mm; }
.cover .band { position: absolute; top: 0; left: 0; right: 0; height: 14mm; background: rgba(255,255,255,.06);
  border-bottom: 1px solid rgba(255,255,255,.12); }
.cover .kicker { position: absolute; top: 5mm; left: 20mm; font-size: 7.8pt; letter-spacing: 2.4pt;
  text-transform: uppercase; color: #93c5fd; font-weight: 600; }
.cover .shield { position: absolute; top: 34mm; right: 18mm; width: 62mm; opacity: .95; }
.cover .titles { position: absolute; top: 58mm; left: 20mm; width: 120mm; }
.cover .eyebrow { font-size: 10pt; color: #93c5fd; font-weight: 600; letter-spacing: 1.2pt; text-transform: uppercase; }
.cover .title { font-size: 46pt; line-height: 1.0; margin: 3mm 0 0; color: #fff; font-weight: 800; letter-spacing: -1pt; }
.cover .subtitle { font-size: 20pt; color: #bfdbfe; font-weight: 300; margin-top: 2mm; }
.cover .tagline { font-size: 10.5pt; color: #cbd5e1; margin-top: 8mm; line-height: 1.6; width: 112mm; }
.cover .stats { position: absolute; top: 150mm; left: 20mm; right: 20mm; }
.cover .stat { box-sizing: border-box; display: inline-block; width: 39.5mm; margin-right: 2.6mm; vertical-align: top;
  background: rgba(255,255,255,.08); border: 1px solid rgba(255,255,255,.16); border-radius: 4mm; padding: 4mm 4mm 3.5mm; }
.cover .stat:last-child { margin-right: 0; }
.cover .stat b { display: block; font-size: 17pt; color: #fff; font-weight: 800; line-height: 1.1; }
.cover .stat span { display: block; font-size: 7.6pt; color: #cbd5e1; margin-top: 1.5mm; line-height: 1.35; }
.cover .pills { position: absolute; top: 196mm; left: 20mm; right: 20mm; }
.cover .pill { display: inline-block; font-size: 7.6pt; color: #dbeafe; border: 1px solid rgba(147,197,253,.45);
  border-radius: 10pt; padding: 1pt 7pt; margin: 0 1.5mm 2mm 0; }
.cover .team { position: absolute; bottom: 20mm; left: 20mm; right: 20mm; background: #ffffff; color: #0f172a;
  border-radius: 5mm; padding: 6mm 7mm; }
.cover .team .label { font-size: 7pt; text-transform: uppercase; letter-spacing: 1.6pt; color: #64748b; font-weight: 700; }
.cover .team .name { font-size: 16pt; font-weight: 800; color: #1e3a8a; margin: 0.6mm 0 3mm; }
.cover .team table { width: 100%; border: none; margin: 0; }
.cover .team td { border: none; padding: 0 4mm 0 0; vertical-align: top; font-size: 9pt; background: none !important; }
.cover .team td .label { display: block; margin-bottom: 1mm; }
.cover .team .repo { font-family: "JetBrains Mono", monospace; font-size: 7.6pt; color: #1d4ed8; }

/* ---------------- TOC ---------------- */
.toc { page: front; }
.toc h2 { font-size: 22pt; color: #0f172a; margin: 0 0 2mm; border: none; }
.toc .intro { color: #64748b; margin-bottom: 8mm; }
.toc ol { list-style: none; padding: 0; margin: 0; }
.toc li { margin: 0; border-bottom: 1px solid #e5e7eb; }
.toc li a { display: block; padding: 2.6mm 0; color: #1f2937; text-decoration: none; font-weight: 600; }
.toc li a::after { content: leader('.') target-counter(attr(href), page); color: #94a3b8; font-weight: 400; }
.toc li .n { display: inline-block; width: 10mm; color: #2563eb; font-weight: 800; }
.toc li.app a { font-weight: 500; color: #475569; }

/* ---------------- chapters ---------------- */
section.chapter { break-before: page; }
h1 { string-set: chapter attr(data-title); font-size: 20pt; color: #0f172a; margin: 0 0 6mm; padding-bottom: 3mm;
     border-bottom: 2.5pt solid #1d4ed8; font-weight: 800; letter-spacing: -0.3pt; }
h1 .num { display: inline-block; background: #1d4ed8; color: #fff; font-size: 12pt; border-radius: 3mm;
          padding: 1mm 3.2mm; margin-right: 4mm; vertical-align: 3pt; }
h2 { font-size: 13pt; color: #1e3a8a; margin: 7mm 0 2.5mm; break-after: avoid; }
h3 { font-size: 10.5pt; color: #334155; margin: 5mm 0 2mm; break-after: avoid; }
p { margin: 0 0 2.6mm; text-align: justify; hyphens: auto; }
ul { margin: 0 0 3mm; padding-left: 5mm; }
li { margin-bottom: 1.2mm; }
li::marker { color: #2563eb; }

table { width: 100%; border-collapse: collapse; margin: 2mm 0 4mm; font-size: 8.4pt; break-inside: auto; }
thead { display: table-header-group; }
tr { break-inside: avoid; }
th { background: #1e3a8a; color: #fff; text-align: left; font-weight: 600; padding: 2mm 2.4mm; }
td { padding: 1.7mm 2.4mm; border-bottom: 1px solid #e5e7eb; vertical-align: top; }
tbody tr:nth-child(even) td { background: #f8fafc; }
table.compact td, table.compact th { padding: 1.2mm 2mm; }

.code { margin: 2mm 0 4mm; border-radius: 2.5mm; overflow: hidden; break-inside: avoid; border: 1px solid #1e293b; }
.code .code-title { background: #1e293b; color: #93c5fd; font: 600 7.4pt Inter; padding: 1.4mm 3mm;
  letter-spacing: .4pt; }
.code pre { margin: 0; background: #0f172a; color: #e2e8f0; font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
  font-size: 7.1pt; line-height: 1.45; padding: 3mm 3.4mm; white-space: pre-wrap; word-break: break-all; }
.code.bad .code-title { background: #450a0a; color: #fecaca; } .code.bad { border-color: #7f1d1d; }
.code.good .code-title { background: #052e16; color: #bbf7d0; } .code.good { border-color: #14532d; }
.code.raw pre { font-size: 6.6pt; }

.callout { border-radius: 2.5mm; padding: 3mm 4mm; margin: 3mm 0 4mm; border-left: 3pt solid; break-inside: avoid; }
.callout.info { background: #eff6ff; border-color: #2563eb; }
.callout.success { background: #ecfdf5; border-color: #059669; }
.callout.warn { background: #fff7ed; border-color: #ea580c; }
.callout.danger { background: #fef2f2; border-color: #dc2626; }

figure { margin: 4mm 0 5mm; break-inside: avoid; text-align: center; }
figure img { border: 1px solid #cbd5e1; border-radius: 2mm; }
figcaption { font-size: 7.8pt; color: #64748b; margin-top: 1.6mm; }
figcaption span { font-weight: 700; color: #1e3a8a; margin-right: 1.5mm; }
.diagram { margin: 3mm 0 5mm; break-inside: avoid; }
.diagram svg { width: 100%; }

.badge { display: inline-block; font-size: 7pt; font-weight: 700; border-radius: 8pt; padding: 0.3pt 6pt;
  letter-spacing: .3pt; vertical-align: 1pt; }
.badge.high { background: #fee2e2; color: #b91c1c; } .badge.medium { background: #ffedd5; color: #c2410c; }
.badge.low { background: #e0f2fe; color: #0369a1; } .badge.ok { background: #dcfce7; color: #15803d; }
.badge.owasp { background: #ede9fe; color: #6d28d9; } .badge.found { background: #fef9c3; color: #a16207; }

.flaw { border: 1px solid #e2e8f0; border-radius: 3mm; padding: 4mm 4.5mm 1mm; margin: 0 0 5mm; break-inside: auto; }
.flaw .head { break-after: avoid; }
.flaw .keep { break-inside: avoid; }
.flaw .head { margin-bottom: 2.5mm; }
.flaw .id { display: inline-block; background: #0f172a; color: #fff; font-weight: 800; border-radius: 2mm;
  padding: 0.6mm 2.4mm; margin-right: 2.5mm; font-size: 9pt; }
.flaw .title { font-size: 11pt; font-weight: 700; color: #0f172a; }
.flaw .meta { float: right; }
.flaw table.kv td:first-child { width: 22%; font-weight: 600; color: #475569; }
.flaw table.kv td { border-bottom: 1px dashed #e5e7eb; background: none !important; }

.tiles { margin: 3mm 0 5mm; }
.tile { box-sizing: border-box; display: inline-block; width: 31%; margin-right: 2.4%; vertical-align: top; border: 1px solid #e2e8f0;
  border-radius: 3mm; padding: 3mm 3.5mm; background: #f8fafc; margin-bottom: 2.4mm; }
.tile:nth-child(3n) { margin-right: 0; }
.tile { margin-right: 2%; }
.tile:nth-child(3n) { margin-right: 0; }
.tile b { display: block; font-size: 15pt; color: #1d4ed8; font-weight: 800; }
.tile span { font-size: 7.8pt; color: #475569; }

.timeline { border-left: 2pt solid #bfdbfe; margin: 2mm 0 5mm 3mm; padding-left: 6mm; }
.timeline .step { position: relative; margin-bottom: 3mm; break-inside: avoid; }
.timeline .step::before { content: counter(tl); counter-increment: tl; position: absolute; left: -10.2mm; top: -0.4mm;
  width: 6.4mm; height: 6.4mm; border-radius: 50%; background: #1d4ed8; color: #fff; font-size: 7.6pt;
  font-weight: 700; text-align: center; line-height: 6.4mm; }
.timeline { counter-reset: tl; }
.timeline .step b { color: #0f172a; }
.missing { color: #b91c1c; }
.small { font-size: 8pt; color: #64748b; }
"""

SHIELD = """<svg class="shield" viewBox="0 0 200 230" xmlns="http://www.w3.org/2000/svg">
 <defs><linearGradient id="s" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#60a5fa"/><stop offset="1" stop-color="#1d4ed8"/></linearGradient></defs>
 <path d="M100 8 L184 40 V108 C184 162 148 202 100 222 C52 202 16 162 16 108 V40 Z" fill="url(#s)" opacity=".28"/>
 <path d="M100 26 L168 52 V108 C168 152 140 184 100 202 C60 184 32 152 32 108 V52 Z" fill="none" stroke="#93c5fd" stroke-width="3"/>
 <path d="M66 112 L92 138 L140 86" fill="none" stroke="#ffffff" stroke-width="12" stroke-linecap="round" stroke-linejoin="round"/>
</svg>"""

# --------------------------------------------------------------------------- cover + toc
cover = f"""
<div class="cover"><div class="grid"></div><div class="band"></div>
 <div class="kicker">TEK-UP University · ING-5-SSIR · DevSecOps project</div>
 {SHIELD}
 <div class="titles">
  <div class="eyebrow">Security report</div>
  <div class="title">HelpDesk</div>
  <div class="subtitle">From vulnerable to defended</div>
  <div class="tagline">How a deliberately insecure ticket system was secured across its entire life cycle —
   code, pipeline, secrets, container, orchestrator, dynamic testing, detection and incident response —
   with every claim backed by evidence.</div>
 </div>
 <div class="stats">
  <div class="stat"><b>9 / 9</b><span>flaws documented, fixed and traced to a commit</span></div>
  <div class="stat"><b>908 → 0</b><span>fixable HIGH/CRITICAL vulnerabilities in the image</span></div>
  <div class="stat"><b>4 → 0</b><span>High alerts in the authenticated DAST scan</span></div>
  <div class="stat"><b>≈ 20 s</b><span>from replayed attack to critical alert</span></div>
 </div>
 <div class="pills">
  <span class="pill">GitLab CI</span><span class="pill">Semgrep</span><span class="pill">Trivy</span><span class="pill">Gitleaks</span>
  <span class="pill">OWASP ZAP</span><span class="pill">Kubernetes · kind</span><span class="pill">Calico</span>
  <span class="pill">Kyverno</span><span class="pill">Prometheus</span><span class="pill">Grafana</span><span class="pill">Distroless</span>
 </div>
 <div class="team">
  <div class="label">Prepared by</div>
  <div class="name">{TEAM}</div>
  <table><tr>
   <td><span class="label">Members</span>{esc(MEMBERS[0])}<br>{esc(MEMBERS[1])}</td>
   <td><span class="label">Application</span>HelpDesk — support ticket system<br>roles user · agent · admin</td>
   <td><span class="label">Repository</span><span class="repo">gitlab.com/zouaghi.wadii69/<br>helpdesk-devsecops</span></td>
  </tr></table>
 </div>
</div>"""

CHAPTERS = [
    ("1", "Executive summary", "s1"), ("2", "Project context and scope", "s2"), ("3", "Threat model", "s3"),
    ("4", "Vulnerable baseline and remediation", "s4"), ("5", "CI/CD pipeline and blocking security gate", "s5"),
    ("6", "Secrets management", "s6"), ("7", "Container hardening", "s7"),
    ("8", "Hardened Kubernetes deployment", "s8"), ("9", "Dynamic application security testing", "s9"),
    ("10", "Observability, detection and incident response", "s10"),
    ("11", "Critical reflection and limitations", "s11"), ("12", "Conclusion and next steps", "s12"),
]
APPS = [("A", "Live demonstration script", "aA"), ("B", "Repository map and reproduction", "aB"),
        ("C", "Declaration of AI assistance", "aC")]
toc = ('<div class="toc"><h2>Contents</h2><p class="intro">Each chapter maps to a requirement of the project '
       'specification; the evidence it cites lives in <code>docs/evidence/</code> of the repository.</p><ol>'
       + "".join(f'<li><a href="#{a}"><span class="n">{n}</span>{esc(t)}</a></li>' for n, t, a in CHAPTERS)
       + "".join(f'<li class="app"><a href="#{a}"><span class="n">{n}</span>Appendix — {esc(t)}</a></li>' for n, t, a in APPS)
       + "</ol></div>")

# --------------------------------------------------------------------------- 1
s1 = section("1", "Executive summary", "s1", f"""
{p("We started from **HelpDesk**, a support ticket application (Flask + PostgreSQL) with three roles and personal data, that was **deliberately built with security flaws**. We then secured every link of its life cycle — writing, building, delivering, running and operating — and, for each requirement of the specification, produced evidence that the control actually works.")}
<div class="tiles">
 <div class="tile"><b>9</b><span>flaws fixed (7 planted, 2 discovered by our tools)</span></div>
 <div class="tile"><b>4 + 1 + 1</b><span>blocking controls: SAST, SCA, secrets, IaC · image scan · DAST</span></div>
 <div class="tile"><b>0</b><span>secrets left in the git history after rotation and purge</span></div>
 <div class="tile"><b>112 MB</b><span>distroless, non-root image (v0: 1.64 GB, root)</span></div>
 <div class="tile"><b>2 layers</b><span>of admission control: Kyverno + Pod Security “restricted”</span></div>
 <div class="tile"><b>9 / 9</b><span>regression checks pass on the hardened cluster</span></div>
</div>
<h2>Before and after</h2>
{table(["Indicator", "v0 — vulnerable", "v1 — secured"], [
    ["Code flaws caught by the blocking SAST gate", "4", "0"],
    ["HIGH/CRITICAL vulnerable dependencies (Trivy fs)", "5 HIGH", "0"],
    ["Container image: size / user", "1.64 GB / root", "112 MB / uid 65532"],
    ["Image: fixable HIGH/CRITICAL vulnerabilities", "908", "0 (35 with no published fix)"],
    ["Secrets in git history (Gitleaks)", "1 detected (+1 not recognised)", "0 — rotated, then purged"],
    ["Authenticated DAST (OWASP ZAP): High / Medium", "4 / 5", "0 / 0"],
    ["Pipeline outcome", "blocked at the static security stage", "green end to end"],
    ["Attack → alert (incident drill)", "no detection", f"≈ 20 s ({t_attack} → {t_fired})"],
], [52, 24, 24])}
<h2>Requirement coverage</h2>
{table(["Specification requirement", "Where it is demonstrated"], [
    ["§4.1 Containerised app, multi-stage minimal image, non-root, no secret", "Chapter 7"],
    ["§4.2 ≥ 4 initial flaws, threat model, OWASP mapping, documented before fixing", "Chapters 3 and 4"],
    ["§4.3 Pipeline with SAST, dependency, image, secret and IaC checks that block", "Chapter 5"],
    ["§4.4 No secret in repo or history; runtime injection; revoke first, purge after", "Chapter 6"],
    ["§4.5 Orchestrator, least privilege, restrictive context, deny-by-default network, admission control", "Chapter 8"],
    ["§4.6 Authenticated DAST after deployment, ≥ 2 flaws confirmed then fixed", "Chapter 9"],
    ["§4.7 Structured logs, security metrics, attack detection, response plan executed", "Chapter 10"],
    ["§6 Honest figures, critical reflection on what the controls do not prove", "Chapter 11"],
], [72, 28])}
{callout("A green pipeline is not proof that the application is secure. The most serious flaw class we planted — an object-level access-control bug (IDOR) — was caught by **none** of the automated tools. Chapter 11 discusses what our controls cannot demonstrate.", "warn", "Reading guide.")}
""")

# --------------------------------------------------------------------------- 2
s2 = section("2", "Project context and scope", "s2", f"""
{p("**HelpDesk** lets employees open support tickets that agents handle. Tickets routinely contain personal data (phone numbers, national ID numbers, bank details), which makes access control and confidentiality central. The topic satisfies the specification's validity criterion:")}
{table(["Criterion", "HelpDesk", ""], [
    ["Application backend", "Flask 3 served by gunicorn", badge("OK", "ok")],
    ["Database", "PostgreSQL 16", badge("OK", "ok")],
    ["Authentication with distinct roles", "user · agent · admin", badge("OK", "ok")],
    ["Sensitive data", "password hashes, e-mail, phone, ID-card and bank details", badge("OK", "ok")],
], [32, 56, 12])}
<h2>Roles</h2>
{table(["Role", "Can do", "Must not do"], [
    ["user", "create, read and comment on **their own** tickets", "read other users' tickets, change roles"],
    ["agent", "read and process every ticket, change ticket status", "manage accounts"],
    ["admin", "everything, including promoting/demoting users", "—"],
], [14, 46, 40])}
<h2>Technology stack</h2>
{table(["Layer", "Choice", "Security responsibility"], [
    ["Application", "Python 3.13, Flask 3.1, Jinja2, psycopg 3, gunicorn 27", "parameterised SQL, auto-escaping, CSRF tokens, security headers, JSON logs, Prometheus metrics"],
    ["Container", "gcr.io/distroless/python3-debian13 (non-root)", "minimal attack surface, no shell"],
    ["CI/CD", "GitLab CI — shared runners + a self-hosted Docker runner", "blocking security gate, ephemeral DAST environment"],
    ["Security tools", "Semgrep, Trivy, Gitleaks, OWASP ZAP", "SAST, SCA/image/IaC, secrets, DAST"],
    ["Orchestration", "Kubernetes 1.37 on kind, Calico CNI", "RBAC, enforced NetworkPolicy, Pod Security Admission"],
    ["Admission control", "Kyverno 1.20 (CEL ValidatingPolicy)", "mandatory workload hardening"],
    ["Observability", "Prometheus, Alertmanager, Grafana (kube-prometheus-stack)", "metrics, alerting, dashboard"],
], [16, 40, 44])}
<h2>Target architecture</h2>
<div class="diagram">{ARCH_SVG}</div>
<p class="small">Figure — deployment on the local kind cluster. Only the flows drawn are allowed by NetworkPolicy; everything else is denied by default.</p>
{callout("All offensive testing (exploitation, DAST) was performed exclusively against our own instances: the local Docker stack, the kind cluster and short-lived CI environments. All accounts, tickets and secrets used are fictitious test data.", "info", "Scope and legality.")}
""")

# --------------------------------------------------------------------------- 3
s3 = section("3", "Threat model", "s3", f"""
{p("We used **STRIDE** on the data-flow diagram above, then mapped each threat to the OWASP Top 10. The model was written against the vulnerable v0 and drove both the choice of planted flaws and the controls that followed.")}
<h2>Assets</h2>
{ul(["Accounts, password hashes and sessions.", "Personal data contained in tickets.",
     "Integrity of the role model (user / agent / admin separation).",
     "Secrets: the Flask `SECRET_KEY` (signs sessions) and the PostgreSQL password.",
     "The delivery chain: repository, pipeline, image registry, cluster.", "Service availability."])}
<h2>Trust boundaries</h2>
{table(["Boundary", "Crossing", "Assumption"], [
    ["TB1", "browser → cluster", "every input is untrusted"],
    ["TB2", "application → database", "queries are parameterised; only the app pod can reach the database"],
    ["TB3", "application → telemetry", "logs never contain secrets or personal data"],
    ["TB4", "repository → pipeline → registry → cluster", "only artefacts that passed every control are deployed"],
], [12, 36, 52])}
<h2>STRIDE analysis</h2>
{table(["Category", "Threat against HelpDesk", "Flaw", "Countermeasure in place"], [
    ["Spoofing", "Forge an admin session with the leaked signing key", "F5", "key injected at runtime, rotated; role re-read from the DB on every request"],
    ["Spoofing", "Brute force / credential stuffing", "—", "PBKDF2 hashing; `login_failed` metric + alert (no rate limiting: accepted limit)"],
    ["Tampering", "SQL injection reading or altering data", "F1", "bound parameters; SAST rule; `sqli_attempt` detection"],
    ["Tampering", "Stored XSS altering pages seen by agents", "F2", "Jinja2 auto-escaping, CSP `script-src 'self'`"],
    ["Tampering", "Cross-site request forgery", "F9", "per-session CSRF token, `SameSite=Lax` cookie"],
    ["Tampering", "Compromised dependency or image in the supply chain", "F6", "SCA and image scans block; pinned versions; no `:latest`"],
    ["Repudiation", "Untraceable privilege change", "—", "`role_changed` audit event with actor, target and request_id"],
    ["Information disclosure", "IDOR: reading other users' tickets", "F3", "object-level authorisation (403) + alert on spikes"],
    ["Information disclosure", "Stack traces / interactive debugger", "F7", "gunicorn without debugger, generic error pages, shell-less image"],
    ["Information disclosure", "Secrets in repository or image", "F5, F7", "Gitleaks on full history, strict `.dockerignore`, image secret scan"],
    ["Information disclosure", "Compromised pod querying the API or the DB", "—", "no service-account token, zero RBAC rights, default-deny network"],
    ["Denial of service", "Resource exhaustion", "—", "mandatory CPU/memory limits (Kyverno), liveness/startup probes"],
    ["Elevation of privilege", "Sign up as admin", "F4", "role forced server-side; custom SAST rule"],
    ["Elevation of privilege", "Container escape to the node", "F7", "non-root, no privilege escalation, `drop: ALL`, seccomp, read-only FS"],
    ["Elevation of privilege", "Open redirect used to phish credentials", "F8", "only same-site relative redirect targets"],
], [17, 33, 8, 42], "compact")}
<h2>OWASP Top 10 mapping (2025 edition, 2021 in brackets)</h2>
{table(["OWASP category", "Covered by"], [
    ["A01 Broken Access Control (A01)", "F3 IDOR · F4 mass assignment · F8 open redirect · F9 CSRF"],
    ["A02 Security Misconfiguration (A05)", "F7 container, debugger, headers · IaC scan · admission control"],
    ["A03 Software Supply Chain Failures (A06/A08)", "F6 dependencies · pipeline gate · image scan"],
    ["A04 Cryptographic Failures (A02)", "F5 hard-coded signing key"],
    ["A05 Injection (A03)", "F1 SQL injection · F2 XSS"],
    ["A06 Insecure Design (A04)", "F4 privilege accepted from the request"],
    ["A07 Authentication Failures (A07)", "forgeable sessions (F5) · no rate limiting (limit)"],
    ["A08 Software or Data Integrity Failures (A08)", "blocking gate, history purge"],
    ["A09 Security Logging & Alerting Failures (A09)", "chapter 10"],
    ["A10 Mishandling of Exceptional Conditions (—)", "v0 leaked SQL errors; v1 returns generic error pages"],
], [44, 56])}
""")

# --------------------------------------------------------------------------- 4
FLAWS = [
    ("F1", "SQL injection in ticket search", "high", "A05 Injection",
     "`app/tickets.py`, `list_tickets()`", "The search term and the user id were glued into the SQL text with an f-string.",
     "Any user could add `') OR 1=1--` to read every ticket, or a `UNION SELECT` to dump the users table (hashes, e-mails, roles).",
     "Bound parameters (`%(pattern)s`, `%(uid)s`), LIKE wildcards escaped, input capped at 100 characters; attempts are counted as `sqli_attempt`.",
     "Custom Semgrep rule · ZAP (High)", "4c674ac",
     '''sql = (
    "SELECT t.id, t.title, ... FROM tickets t JOIN users u ON u.id = t.owner_id "
    f"WHERE (t.title ILIKE '%{q}%' OR t.description ILIKE '%{q}%')"
)
if session.get("role") == "user":
    sql += f" AND t.owner_id = {uid}"''',
     '''clauses = [..., "WHERE (t.title ILIKE %(pattern)s OR t.description ILIKE %(pattern)s)"]
params = {"pattern": "%" + _escape_like(q) + "%"}
if g.user["role"] not in STAFF:
    clauses.append("AND t.owner_id = %(uid)s")
    params["uid"] = g.user["id"]
tickets = get_db().execute(" ".join(clauses), params).fetchall()'''),
    ("F2", "Reflected and stored cross-site scripting", "high", "A05 Injection",
     "`templates/tickets.html`, `templates/ticket.html`", "The `|safe` filter disabled Jinja2 auto-escaping on user input.",
     "JavaScript ran in the victim's browser; a malicious comment targeted every agent who opened the ticket.",
     "Both `|safe` filters removed (auto-escaping); Content-Security-Policy `script-src 'self'` as defence in depth.",
     "Custom Semgrep rule · ZAP (High ×3)", "adb930e",
     '''<p class="muted">Résultats pour : {{ q|safe }}</p>
<div>{{ c.body|safe }}</div>''',
     '''<p class="muted">Résultats pour : {{ q }}</p>
<div class="body">{{ c.body }}</div>'''),
    ("F3", "Insecure direct object reference (IDOR)", "high", "A01 Broken Access Control",
     "`app/tickets.py`, `view_ticket()` and `add_comment()`", "Tickets were loaded by id with no ownership check.",
     "Changing the number in `/tickets/3` exposed another user's ticket and personal data (ID card, bank details).",
     "`_ticket_for_current_user()`: owner, agent or admin only, otherwise 403 and an `access_denied` event.",
     "Manual test only — no tool detected it", "4c674ac",
     '''ticket = db.execute("SELECT t.*, ... WHERE t.id = %s", (ticket_id,)).fetchone()
# no check that the ticket belongs to the current user''',
     '''if g.user["role"] not in STAFF and ticket["owner_id"] != g.user["id"]:
    security_event("access_denied", resource="ticket", resource_id=ticket_id)
    abort(403)'''),
    ("F4", "Role mass assignment at sign-up", "high", "A01 / A06 Insecure Design",
     "`app/auth.py`, `register()`", "The role was read from the POST body although the form never showed it.",
     "Adding `role=admin` to the sign-up request created an administrator account.",
     "Role forced to `user` server-side; the role is re-read from the database on every request (the cookie is never trusted for privileges).",
     "Custom Semgrep rule", "73afcd7",
     '''role = request.form.get("role", "user")
db.execute("INSERT INTO users (..., role) VALUES (%s, %s, %s, %s, %s)", (..., role))''',
     '''# role is never taken from the request
db.execute("INSERT INTO users (...) VALUES (%s, %s, %s, %s, 'user')", (...))'''),
    ("F5", "Hard-coded secrets", "high", "A04 Cryptographic Failures",
     "`app/config.py`, committed `.env`", "The session-signing key and a default DB password lived in the code and the repository.",
     "Whoever reads the code can forge a signed admin session without any password; database credentials exposed.",
     "Required environment variables (untracked `.env` locally, Kubernetes Secret in the cluster); rotation then history purge (chapter 6).",
     "Gitleaks", "869d34b",
     '''SECRET_KEY = "<hard-coded value — purged from history>"
DATABASE_URL = os.environ.get("DATABASE_URL",
    "postgresql://helpdesk:<password>@db:5432/helpdesk")''',
     '''SECRET_KEY = _required("SECRET_KEY")      # refuses to start without it
DATABASE_URL = _required("DATABASE_URL")'''),
    ("F6", "Vulnerable dependencies", "high", "A03 Supply Chain",
     "`requirements.txt`", "Old releases pinned: Flask 2.2.2, Werkzeug 2.2.2, gunicorn 20.1.0.",
     "5 HIGH CVEs (session cookie disclosure, debugger RCE, HTTP request smuggling, resource exhaustion).",
     "Flask 3.1.3, Werkzeug 3.1.9, Jinja2 3.1.6, gunicorn 27.0.1, psycopg 3.3.9 — Trivy: 0 HIGH/CRITICAL.",
     "Trivy fs (SCA)", "268fe0a",
     "Flask==2.2.2\nWerkzeug==2.2.2\nJinja2==3.1.2\ngunicorn==20.1.0",
     "Flask==3.1.3\nWerkzeug==3.1.9\nJinja2==3.1.6\ngunicorn==27.0.1"),
    ("F7", "Unhardened container, debugger, missing headers", "high", "A02 Misconfiguration",
     "`Dockerfile`, HTTP responses", "Full base image, root user, whole build context copied, Flask dev server with the interactive debugger, no security headers.",
     "908 HIGH/CRITICAL in the image, `.env` and `.git` shipped inside it, stack traces and a debugger console exposed.",
     "Distroless multi-stage image running as uid 65532, strict `.dockerignore`, gunicorn; CSP, X-Frame-Options, nosniff, Referrer-Policy, hardened cookie.",
     "Trivy image & config · ZAP (Medium)", "9768d4c",
     '''FROM python:3.10
COPY . .
ENV FLASK_DEBUG=1
CMD ["sh", "-c", "flask init-db && flask run --host 0.0.0.0"]''',
     '''FROM python:3.13-slim AS builder
RUN pip install --no-compile --target /deps -r requirements.txt
FROM gcr.io/distroless/python3-debian13:nonroot
COPY --from=builder /deps /deps
USER 65532:65532
ENTRYPOINT ["python3", "docker/entrypoint.py"]'''),
    ("F8", "Open redirect after login (found by our tools)", "medium", "A01 Broken Access Control",
     "`app/auth.py`, `login()`", "The `?next=` parameter was used as a redirect target without validation.",
     "A crafted link sends the victim to a phishing site right after a genuine login.",
     "`is_safe_redirect()` accepts only same-site relative paths (`/…`, never `//…`).",
     "Semgrep community rules", "73afcd7",
     'return redirect(request.args.get("next") or url_for("tickets.list_tickets"))',
     '''target = request.args.get("next", "")
if not is_safe_redirect(target):
    target = url_for("tickets.list_tickets")
return redirect(target)'''),
    ("F9", "Missing anti-CSRF tokens (found by our tools)", "medium", "A01 Broken Access Control",
     "every POST form", "No per-session token on state-changing requests.",
     "Another site could make a logged-in user post comments or, for an admin, change roles.",
     "Random per-session token checked in constant time on every state-changing request (400 + `csrf_failure` event otherwise).",
     "OWASP ZAP (Medium)", "adb930e",
     '<form method="post" class="card">\n  <label>Ajouter un commentaire ...',
     '<form method="post" class="card">\n  <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">'),
]


def flaw_card(f):
    fid, title, sev, owasp, loc, cause, impact, fix, det, commit, before, after = f
    return f"""<div class="flaw"><div class="keep"><div class="head"><span class="meta">{badge(sev.upper(), sev)} {badge(owasp, 'owasp')}</span>
<span class="id">{fid}</span><span class="title">{esc(title)}</span></div>
{table(None, [["Location", loc], ["Root cause", cause], ["Impact", impact], ["Fix", fix],
                  ["Detected by", det], ["Fixing commit", f"`{commit}`"]], [22, 78], "kv")}</div>
{code(before, "Before — v0", "bad")}{code(after, "After — v1", "good")}</div>"""


s4 = section("4", "Vulnerable baseline and remediation", "s4", f"""
{p("The specification requires starting from a **deliberately imperfect** base with at least four distinct flaws. We planted seven (F1–F7) to exercise every control of the pipeline, and our tools revealed two more (F8, F9). Each flaw followed the same life cycle:")}
<div class="timeline">
 <div class="step"><b>Document</b> — location, root cause and impact written in <code>docs/FLAWS.md</code> before any fix (tag <code>v0-vulnerable</code>).</div>
 <div class="step"><b>Exploit</b> — demonstrated against our own local instance.</div>
 <div class="step"><b>Fix</b> — one dedicated commit per flaw group, referenced below.</div>
 <div class="step"><b>Verify</b> — <code>scripts/verify-fixes.ps1</code> replays the original weakness and expects it to be blocked; the pipeline and DAST confirm independently.</div>
</div>
<h2>Summary</h2>
{table(["ID", "Flaw", "Severity", "Detected by", "Commit"], [[f[0], f[1], badge(f[2].upper(), f[2]), f[8], f"`{f[9]}`"] for f in FLAWS], [7, 41, 12, 28, 12])}
<h2>Flaw by flaw</h2>
{"".join(flaw_card(f) for f in FLAWS)}
<h2>Verification</h2>
{p("`scripts/verify-fixes.ps1` replays each weakness against a running instance. Final run on the hardened Kubernetes deployment:")}
{table(["Flaw", "Check", "Result"], [
    ["F1", "Search `') OR 1=1--` does not reveal bob's tickets", badge("OK", "ok")],
    ["F2", "`<script>` payload is returned escaped (`&lt;script&gt;`)", badge("OK", "ok")],
    ["F3", "alice cannot open bob's ticket #3 (HTTP 403)", badge("OK", "ok")],
    ["F4", "Sign-up with `role=admin` gives no admin access (HTTP 403)", badge("OK", "ok")],
    ["F5", "No hard-coded `SECRET_KEY` in the code", badge("OK", "ok")],
    ["F7", "CSP, X-Frame-Options and nosniff headers present", badge("OK", "ok")],
    ["F7", "Session cookie is HttpOnly and SameSite=Lax", badge("OK", "ok")],
    ["F8", "`next=//evil.example` is ignored after login", badge("OK", "ok")],
    ["F9", "POST without a CSRF token is rejected (HTTP 400)", badge("OK", "ok")],
], [8, 78, 14])}
{figure("15-app-xss-echappe.jpg", "Hardened app on the cluster: the injected `<script>` is displayed as plain text instead of running (F2).", "80%")}
{figure("16-app-idor-refuse.jpg", "alice requests bob's ticket #3 and gets “Accès refusé” (access denied); an `access_denied` event is logged (F3).", "55%")}
""")

# --------------------------------------------------------------------------- 5
s5 = section("5", "CI/CD pipeline and blocking security gate", "s5", f"""
{p("Every push to GitLab runs `.gitlab-ci.yml`. A stage only starts if the previous one succeeded, so vulnerable code can never be built, declared clean, or reach the test environment.")}
<div class="diagram">{PIPE_SVG}</div>
<h2>Stages and controls</h2>
{table(["Stage", "Control", "Tool and configuration", "Breaks the build when…"], [
    ["static_security", "Static analysis (SAST)", "Semgrep: custom rules (`.semgrep.yml`) block; community packs `p/python`, `p/flask`, `p/security-audit` run as advisory", "a custom rule matches"],
    ["static_security", "Dependencies (SCA)", "Trivy fs, `--ignore-unfixed`", "a fixable HIGH/CRITICAL CVE exists"],
    ["static_security", "Secrets, redacted", "Gitleaks on the **full history** of the commit (`GIT_DEPTH 0`, `--log-opts=$CI_COMMIT_SHA`), custom rule for the app key", "any secret is found"],
    ["static_security", "Infrastructure as code", "Trivy config on the Dockerfile and Kubernetes manifests", "a HIGH/CRITICAL misconfiguration exists"],
    ["build", "Build and publish", "Docker-in-Docker, image pushed to the project registry", "—"],
    ["image_security", "Container image", "Trivy image: vulnerabilities, embedded secrets, misconfiguration", "fixable HIGH/CRITICAL, a secret, or root"],
    ["dynamic_test", "DAST", "OWASP ZAP full scan, authenticated, on an ephemeral environment", "a High-risk alert remains"],
], [15, 16, 43, 26], "compact")}
<h2>Design decisions</h2>
{ul([
    "**The four static checks run in parallel.** Each one runs and blocks independently, so a single pipeline shows every problem at once instead of stopping at the first.",
    "**DAST runs after deployment, against a dedicated environment.** The job starts PostgreSQL and the image that has just been scanned as CI services on an isolated network; ZAP attacks it and the environment disappears with the job.",
    "**A baseline proves the scanner works.** Because the gate keeps vulnerable code away from deployment, the manual jobs `build:v0-baseline` and `dast:v0-baseline` rebuild the original application from the `v0-vulnerable` tag and fail if ZAP finds **nothing**.",
    "**Self-hosted runner.** A GitLab runner in a Docker container on our machine (Docker executor) complements the shared runners.",
])}
<h2>Blocking policy</h2>
{table(["Severity", "Decision", "Justification"], [
    ["CRITICAL", badge("BLOCKS", "high"), "remotely exploitable, often unauthenticated — never shipped"],
    ["HIGH", badge("BLOCKS", "high"), "on this app the serious flaws appear as HIGH (v0 dependencies: 5 HIGH / 0 CRITICAL); blocking only CRITICAL would let them through"],
    ["MEDIUM", badge("WARNS", "medium"), "contextual risk tracked as debt; a permanently red build would end up being ignored"],
    ["LOW / INFO", badge("WARNS", "low"), "mostly noise, reviewed periodically"],
], [15, 15, 70])}
{ul([
    "**Unfixed vulnerabilities do not block** (`--ignore-unfixed`): a red build must point to an action. The distroless base still has 35 HIGH with no published fix; they are tracked, and turn the build red automatically as soon as a fix ships.",
    "**Secrets: zero tolerance.** A secret is revoked and purged, never allow-listed.",
    "**Exceptions are dated and justified:** `.trivyignore` entries need a reason and a review date (7 days max for a CRITICAL, 30 for a HIGH); a `# nosemgrep` needs an explanatory comment — the only one in the code marks the validated redirect of F8.",
])}
<h2>Evidence: the gate really blocks</h2>
{p("Two demonstration branches exercise the current pipeline, and `main` goes green:")}
{table(["Branch", "What it contains", "Expected", "Observed"], [
    ["`demo/v0-gate`", "the original v0 application code", "SAST, SCA, IaC fail", badge("3 jobs failed", "high")],
    ["`demo/secret-pushed`", "a random test key hard-coded in `config.py`", "only Gitleaks fails", badge("1 job failed", "high")],
    ["`main`", "the secured v1", "everything passes", badge("passed", "ok")],
], [22, 38, 22, 18])}
{figure("10-pipeline-demo-v0-gate.jpg", "`demo/v0-gate`: the original code fails SAST, SCA and IaC; build, image scan and DAST are skipped.")}
{figure("13-semgrep-v0-bloque.jpg", "SAST job on v0: the custom rules report 4 findings and the job exits with code 1.")}
{figure("11-pipeline-demo-secret-pushed.jpg", "`demo/secret-pushed`: only the secret-detection job fails.")}
{figure("12-gitleaks-secret-bloque.jpg", "Gitleaks output: the secret value is REDACTED, the custom rule `helpdesk-hardcoded-secret-key` matched.")}
{figure("14-pipeline-main-vert.jpg", "`main` (v1): every stage green, DAST included.")}
<h2>Problems met while building the pipeline</h2>
{table(["Symptom", "Root cause", "Resolution"], [
    ["Semgrep job exits with code 2 and no output", "the official `semgrep/semgrep` image dies silently on GitLab shared runners", "install Semgrep with pip in `python:3.12-slim`"],
    ["`ModuleNotFoundError: pkg_resources`", "setuptools ≥ 81 removed `pkg_resources`, still imported by a Semgrep dependency", "pin `setuptools<81`"],
    ["Our SQL-injection rule never matched", "the regex was a YAML `|` block, which appends an invisible newline", "single-quoted regex; rule now tested against v0"],
    ["Pipeline refused: `dast_configuration`", "GitLab reserves the job name `dast` for its managed DAST", "renamed the stage and job"],
    ["`main` red because of another branch", "the CI clone contains all branches and Gitleaks scanned them all", "`--log-opts=$CI_COMMIT_SHA`: full history of the commit under test"],
], [30, 40, 30], "compact")}
""")

# --------------------------------------------------------------------------- 6
rotation = [l for l in evidence("01-rotation-secrets.txt") if l.strip()]
s6 = section("6", "Secrets management", "s6", f"""
{p("Two secrets were exposed on purpose in v0 (flaw F5): the Flask `SECRET_KEY` that signs session cookies, and the PostgreSQL password. A secret that reached a remote repository must be treated as **compromised** — it may already be cloned, cached or copied into a CI log. Deleting it from history does not un-publish it, which is why **rotation always comes first**.")}
<h2>Revoke first, purge after — what we did</h2>
<div class="timeline">
 <div class="step"><b>Detect.</b> Gitleaks breaks the pipeline: `SECRET_KEY` found in `app/config.py` in the initial commit.</div>
 <div class="step"><b>Revoke / rotate.</b> New random key and database password generated (<code>scripts/new-env.ps1</code>) and injected <b>at runtime</b> — untracked <code>.env</code> locally, Kubernetes Secret in the cluster.</div>
 <div class="step"><b>Prove the old values are dead.</b> A genuine session cookie issued by v0 is rejected by v1 (HTTP 302 to <code>/login</code>); PostgreSQL rejects the old password over the network.</div>
 <div class="step"><b>Remove from the code.</b> Commit <code>fix(F5)</code>: the variables become mandatory, <code>.env</code> leaves the index, <code>.env.example</code> documents them.</div>
 <div class="step"><b>Purge the history.</b> <code>git filter-repo --replace-text</code> replaces both values and <code>--invert-paths --path .env</code> removes the file from every commit — 6 occurrences before, 0 after — after a backup bundle.</div>
 <div class="step"><b>Publish.</b> <code>main</code> is protected: force-push allowed for a minute, history and tag pushed, protection restored immediately.</div>
 <div class="step"><b>Clean the server.</b> GitLab <i>Repository cleanup</i> with the filter-repo commit map removes internal references (pipelines, merge requests) to the old commits.</div>
 <div class="step"><b>Verify.</b> Gitleaks on the complete history: <b>no leaks found</b>; the CI secret job is green.</div>
</div>
{code(chr(10).join(rotation), "Raw evidence — docs/evidence/01-rotation-secrets.txt (labels in French)", "raw")}
<h2>Secrets at runtime</h2>
{table(["Environment", "Where secrets live", "How they reach the app"], [
    ["Local (Docker Compose)", "untracked `.env`, random values", "environment variables"],
    ["Kubernetes", "Secrets `helpdesk-app` / `helpdesk-db`, random values created by the deploy script", "`secretKeyRef` — never written in a manifest"],
    ["CI DAST environment", "per-pipeline throwaway values", "job variables, destroyed with the job"],
], [24, 42, 34])}
{callout("Purging cannot reach clones made before the purge, and old CI job logs remain readable (Gitleaks had already redacted the value). Kubernetes Secrets are base64, not encrypted at rest on our local cluster; production would need etcd encryption or a vault. A local pre-commit Gitleaks hook would stop leaks even before the push.", "warn", "Limits.")}
""")

# --------------------------------------------------------------------------- 7
s7 = section("7", "Container hardening", "s7", f"""
{p("The v0 image was a textbook anti-pattern. The v1 image is built in two stages: dependencies are installed in a full Python image, and only the resulting packages and the application code are copied into a **distroless** runtime that contains no shell and no package manager.")}
{table(["", "v0", "v1"], [
    ["Base image", "`python:3.10` (full Debian), single stage", "`gcr.io/distroless/python3-debian13:nonroot`, multi-stage"],
    ["User", "root", "uid 65532"],
    ["Shell / package manager", "yes / yes", "no / no"],
    ["Build context", "everything, including `.env` and `.git`", "app code and dependencies only (`.dockerignore`)"],
    ["Server", "Flask development server + interactive debugger", "gunicorn (1 worker × 4 threads), control socket disabled"],
    ["Startup", "crashes if the database is not ready", "waits for PostgreSQL, initialises the schema, then execs gunicorn"],
    ["Size", "1.64 GB", "112 MB"],
    ["Fixable HIGH/CRITICAL (Trivy)", "908", "0"],
], [24, 38, 38])}
{code('''# builder: Python 3.13 matches the interpreter in distroless/python3-debian13
FROM python:3.13-slim AS builder
COPY requirements.txt .
RUN pip install --no-compile --target /deps -r requirements.txt

FROM gcr.io/distroless/python3-debian13:nonroot
ENV PYTHONPATH=/deps PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY --from=builder /deps /deps
COPY app ./app
COPY wsgi.py gunicorn.conf.py ./
COPY docker/entrypoint.py ./docker/entrypoint.py
USER 65532:65532
EXPOSE 5000 9100
ENTRYPOINT ["python3", "docker/entrypoint.py"]''', "Dockerfile (v1, abridged)", "good")}
{p("We first used the Debian 12 distroless line and measured 121 fixable HIGH/CRITICAL vulnerabilities: that line is no longer refreshed. Switching to Debian 13 brought the fixable count to **0**. The image also runs with a **read-only root filesystem** in Kubernetes; gunicorn uses `/dev/shm` for its worker heartbeat.")}
""")

# --------------------------------------------------------------------------- 8
s8 = section("8", "Hardened Kubernetes deployment", "s8", f"""
{p("The application runs on a local **kind** cluster (accepted by the specification). kind's default network plugin silently ignores NetworkPolicy, so it is disabled and replaced by **Calico** — otherwise a “deny everything” rule would look fine on paper and protect nothing. The entire environment is rebuilt by `scripts/deploy-kind.ps1`, and every proof below is regenerated by `scripts/verify-k8s.ps1`.")}
<h2>Least privilege (RBAC)</h2>
{table(["Identity", "Question", "Answer"], [
    ["ci-deployer", "patch deployments in helpdesk?", badge("yes", "ok")],
    ["ci-deployer", "read secrets in helpdesk?", badge("no", "high")],
    ["ci-deployer", "exec into pods?", badge("no", "high")],
    ["ci-deployer", "delete deployments?", badge("no", "high")],
    ["ci-deployer", "list pods in kube-system?", badge("no", "high")],
    ["helpdesk-app", "list pods?", badge("no", "high")],
    ["helpdesk-app", "read secrets?", badge("no", "high")],
], [24, 56, 20])}
{p("The application and database service accounts have **no permission at all** and no API token mounted (`automountServiceAccountToken: false`): a compromised pod cannot talk to the Kubernetes API.")}
<h2>Restrictive security context</h2>
{table(["Setting", "helpdesk-app", "helpdesk-db"], [
    ["runAsNonRoot / uid", "true / 65532", "true / 999"],
    ["allowPrivilegeEscalation", "false", "false"],
    ["readOnlyRootFilesystem", "true (tmpfs for /tmp)", "true (emptyDir for run and tmp)"],
    ["capabilities", "drop ALL", "drop ALL"],
    ["seccompProfile", "RuntimeDefault", "RuntimeDefault"],
    ["service-account token", "not mounted", "not mounted"],
    ["limits", "500m CPU · 256 Mi", "500m CPU · 512 Mi"],
    ["probes", "startup, readiness, liveness on /healthz", "pg_isready"],
], [32, 34, 34])}
<h2>Network segmentation</h2>
{p("A `default-deny-all` policy blocks every ingress and egress flow in the namespace; targeted policies then open only what the application needs.")}
{table(["Flow", "Policy", "Test", "Result"], [
    ["anything → app :5000", "app-allow-http-ingress", "GET /healthz from outside", badge("allowed", "ok")],
    ["app → db :5432", "app-allow-egress-to-db + db-allow-ingress-from-app", "TCP connect from the app pod", badge("allowed", "ok")],
    ["monitoring → app :9100", "app-allow-metrics-from-monitoring", "Prometheus target “up”", badge("allowed", "ok")],
    ["all pods → DNS :53", "allow-dns-egress", "name resolution works", badge("allowed", "ok")],
    ["test pod → db :5432", "none (default deny)", "`nc -z db 5432`", badge("blocked", "high")],
    ["test pod → Internet", "none (default deny)", "`nc -z 1.1.1.1 443`", badge("blocked", "high")],
    ["app → Internet", "none (default deny)", "TCP connect to 1.1.1.1:443", badge("blocked", "high")],
], [22, 36, 26, 16], "compact")}
<h2>Admission control</h2>
{p("Hardening is **mandatory**, not optional. A Kyverno `ValidatingPolicy` (Kyverno 1.20, CEL expressions, action `Deny`) applies six rules to every Pod in the namespace, and Kyverno automatically generates the same rules for Deployments, StatefulSets, ReplicaSets, DaemonSets, Jobs and CronJobs. The namespace additionally enforces the built-in Pod Security Admission profile `restricted` — two independent layers.")}
{table(["Rule", "Rejects a workload that…"], [
    ["run as non-root", "does not set `runAsNonRoot: true`"],
    ["no privilege", "is privileged or allows privilege escalation"],
    ["read-only root FS", "can write to its root filesystem"],
    ["drop capabilities", "does not drop ALL Linux capabilities"],
    ["resource limits", "has no CPU or memory limit"],
    ["pinned image", "uses an untagged or `:latest` image"],
], [28, 72])}
{code(chr(10).join(['$ kubectl apply -f k8s/admission-tests/bad-deployment.yaml', kyverno_denial, '',
                    '$ kubectl apply -f k8s/admission-tests/bad-pod.yaml', psa_denial]),
      "Non-compliant workloads refused (the Kyverno message is our own policy text, in French: “containers must run as non-root”)", "raw")}
{callout("Kyverno 1.20 removed the legacy `ClusterPolicy` type: the API still accepts reads but refuses create/update. Our first policies were written in that format and were rejected at deployment; we migrated them to the CEL-based `ValidatingPolicy`.", "info", "Migration note.")}
""")

# --------------------------------------------------------------------------- 9
s9 = section("9", "Dynamic application security testing", "s9", f"""
<h2>Method</h2>
{ul([
    "**Ephemeral, dedicated environment.** The `dast:zap` job declares two CI services — `postgres:16` and the image just built and scanned — on a private network (`FF_NETWORK_PER_BUILD`). Secrets are throwaway per-pipeline values; the environment only contains demo data and disappears with the job.",
    "**Authenticated.** `scripts/dast/run_zap.py` waits for `/healthz`, logs in as the test user (handling the CSRF token), and injects the session cookie into every ZAP request through a replacer rule, so the spider and the active scanner explore the logged-in application.",
    "**Full scan.** `zap-full-scan.py`: spider, then active attacks (SQL injection, XSS, path traversal, command injection, …) on every form and parameter.",
    "**Policy as code.** The script reads ZAP's JSON report: in `gate` mode any High alert fails the job; in `expect-findings` mode (v0 baseline) the job fails if no Medium/High is found.",
])}
<h2>Results: v0 versus v1</h2>
{table(["ZAP alert", "Risk", "Flaw", "v0", "v1"], [
    ["SQL Injection (parameter `q`)", badge("HIGH", "high"), "F1", badge("found", "found"), "—"],
    ["Cross Site Scripting — Reflected (`q`)", badge("HIGH", "high"), "F2", badge("found", "found"), "—"],
    ["Cross Site Scripting — Persistent (`body`)", badge("HIGH", "high"), "F2", badge("found", "found"), "—"],
    ["Cross Site Scripting — DOM based", badge("HIGH", "high"), "F2", badge("found", "found"), "—"],
    ["Absence of Anti-CSRF Tokens", badge("MEDIUM", "medium"), "F9", badge("found", "found"), "—"],
    ["Content Security Policy header not set", badge("MEDIUM", "medium"), "F7", badge("found", "found"), "—"],
    ["Missing anti-clickjacking header", badge("MEDIUM", "medium"), "F7", badge("found", "found"), "—"],
    ["Total High / Medium", "", "", "4 / 5", "0 / 0"],
], [46, 14, 8, 16, 16])}
{p("Four distinct flaws (F1, F2, F7, F9) are confirmed dynamically — the specification asks for at least two — and disappear after the fixes: on v1 only two Low informational alerts remain. The local run and the CI baseline job produced **exactly the same** v0 result (4 High / 5 Medium).")}
{figure("20-zap-rapport-v0.jpg", "ZAP HTML report for v0 — the four High alerts (red) and the Medium findings.")}
{figure("22-ci-dast-v0-baseline.jpg", "CI job `dast:v0-baseline`: the scanner finds the v0 flaws again inside the pipeline.")}
{figure("21-ci-dast-v1.jpg", "CI job `dast:zap` on v1: `FAIL-NEW: 0`, only Low alerts — the job passes.")}
{callout("On v0, ZAP also reported a “Buffer Overflow” on the ticket title. In Python this is not a memory overflow: an over-long title triggered an unhandled database error (HTTP 500). The finding pointed to a real robustness bug, but its label and severity had to be reassessed by a human — v1 caps input lengths and returns generic error pages.", "info", "Interpreting a finding.")}
""")

# --------------------------------------------------------------------------- 10
drill_rows = [
    [t_attack, "Attack", "A compromised test account sends SQL-injection and XSS payloads to the search, then tries to open another user's tickets (#3, #4)."],
    [t_fired, "Detect", "Prometheus fires `HelpdeskInjectionAttempt` (critical) for `sqli_attempt` and `xss_attempt`; Alertmanager shows it with its runbook link."],
    [t_alert_seen, "Triage", f"{n_events} security events in the JSON logs, correlated by `request_id` to `user_id=3`. Parameterised queries returned no data and the IDOR attempts got 403 → severity P2 (active, unsuccessful attack)."],
    [t_contained, "Contain", "Logs preserved; `SECRET_KEY` rotated in the Kubernetes Secret and the deployment restarted — every session is invalidated."],
    [t_cookie, "Contain", "The attacker's previously valid cookie now gets HTTP 302 → `/login`."],
    [t_erad, "Eradicate", "`verify-fixes.ps1` replayed against the cluster: 9 / 9 checks pass, no regression."],
    [t_recov, "Recover", "`/healthz` returns ok; the Grafana dashboard is monitored for recurrence."],
    ["after", "Learn", "Actions: add rate limiting on `/login`, route alerts to an on-call channel."],
]
s10 = section("10", "Observability, detection and incident response", "s10", f"""
<h2>Structured, correlated logs</h2>
{p("Every request produces one JSON log line carrying a **`request_id`** (taken from or returned in the `X-Request-ID` header), the `user_id`, path, status and duration. Security events are logged with the **name** of the suspicious parameter — never its value. No password, cookie, e-mail or request payload is ever logged; we checked the logs for the test passwords and payloads and found none.")}
{code(chr(10).join(log_sample), "Sample security events (docs/evidence/03)", "raw")}
<h2>Security metrics and alerts</h2>
{table(["Metric / alert", "Meaning"], [
    ["`helpdesk_security_events_total{{event}}`", "counter per event type: `sqli_attempt`, `xss_attempt`, `login_failed`, `access_denied`, `csrf_failure`, `role_changed`"],
    ["`helpdesk_http_requests_total`, latency histogram", "traffic and performance by endpoint and status"],
    ["alert `HelpdeskInjectionAttempt` (critical)", "any injection attempt in the last 2 minutes"],
    ["alert `HelpdeskBruteForce` (warning)", "more than 10 failed logins in 5 minutes"],
    ["alert `HelpdeskAccessDeniedSpike` (warning)", "more than 5 refused accesses in 5 minutes (enumeration / IDOR)"],
    ["alert `HelpdeskCSRFFailures` (warning)", "more than 3 CSRF rejections in 5 minutes"],
], [42, 58])}
{p("Metrics are served on an internal port (9100) that NetworkPolicy opens only to the `monitoring` namespace, so `/metrics` is never reachable from outside. Counters are initialised at zero at start-up so that Prometheus' `increase()` sees the very first attack.")}
<h2>Incident response plan</h2>
{table(["Phase", "Key actions (scenario A — injection)"], [
    ["Detect", "alert received; collect related `request_id`s and the source `user_id` / address from the logs"],
    ["Contain", "preserve evidence; disable the account; rotate `SECRET_KEY` to kill every session; block the source if external"],
    ["Eradicate", "confirm the vector is closed (regression script, DAST); fix, test and redeploy through the gate if needed"],
    ["Recover", "check health, watch the dashboard for 30 minutes"],
    ["Learn", "blameless review within 5 days, update detection rules and this plan"],
], [16, 84])}
{p("The full plan — roles, P1–P3 severities, three scenarios (injection, brute force, abnormal access) and an incident-log template — is in `docs/INCIDENT-RESPONSE.md`.")}
<h2>Drill: replayed attack, detection and response</h2>
{p("`scripts/incident-drill.ps1` replays an attack against the cluster and executes scenario A, timestamping every step:")}
{table(["Time", "Phase", "What happened"], drill_rows, [11, 13, 76], "compact")}
{callout(f"Attack at {t_attack}, critical alert at {t_fired}: about 20 seconds — one scrape interval plus one rule evaluation.", "success", "Detection time.")}
{figure("30-grafana-securite.jpg", "Grafana dashboard “HelpDesk — Sécurité” during the drill: injection attempts, refused accesses and CSRF rejections.")}
{figure("31-alertmanager-alerte.jpg", "Alertmanager: `HelpdeskInjectionAttempt` firing, with its description and runbook link. The fractional count is Prometheus extrapolating `increase()`.")}
""")

# --------------------------------------------------------------------------- 11
s11 = section("11", "Critical reflection and limitations", "s11", f"""
<h2>What our controls do not prove</h2>
{ul([
    "**A green pipeline is not proof of security.** No tool detected the IDOR (F3): SAST only matches code patterns and DAST cannot know that alice must not see bob's ticket. Business-logic authorisation needs dedicated tests and human review.",
    "**Our own rules can be wrong.** The custom Semgrep rule for SQL injection never fired for part of the project because its regular expression ended with an invisible newline. The v0 pipeline failed anyway thanks to the other rules, which hid the defect. We found it only by replaying our rules against v0. Security controls must be tested like code.",
    "**Scanners only see what is known.** Published CVEs and recognisable secret formats: Gitleaks did not flag the v0 database password, and 35 vulnerabilities of the base image have no fix yet.",
    "**Tool output needs interpretation.** The “Buffer Overflow” reported by ZAP was a 500 error; the alert counted “2.286 attempts” because `increase()` extrapolates.",
    "**Detection has blind spots.** During our first drill Prometheus had just started: its first sample already contained the attack, so `increase()` saw no rise and no alert fired. An attack right after a fresh install can be missed.",
    "**Figures are orders of magnitude.** CVE counts change weekly; pipeline durations depend on shared runners.",
])}
<h2>Accepted limitations</h2>
{table(["Limitation", "Consequence", "What production would need"], [
    ["No rate limiting on `/login`", "brute force is detected, not prevented", "rate limiting / account lock-out, WAF"],
    ["Alerts not routed", "someone must watch Alertmanager", "e-mail / chat / on-call routing"],
    ["No log centralisation", "correlation via `kubectl logs`", "Loki or a SIEM"],
    ["Secrets not encrypted at rest in etcd", "base64 only on the local cluster", "etcd encryption or a vault (External Secrets)"],
    ["`Secure` cookie flag off", "acceptable on local HTTP only", "TLS ingress, flag on (default)"],
    ["History purge", "no effect on earlier clones", "rotation (done first)"],
    ["Single replica", "no high availability", "replicas, PodDisruptionBudget"],
], [30, 34, 36], "compact")}
""")

# --------------------------------------------------------------------------- 12
s12 = section("12", "Conclusion and next steps", "s12", f"""
{p("Starting from an application that leaked data through its search box, trusted its users with their own role and shipped its secrets in the repository, we built a delivery chain in which each of those mistakes is **blocked before deployment**, a hardened runtime that **refuses** non-compliant workloads and unnecessary network flows, and an operations loop that **detects** an attack within seconds and has a rehearsed **response**.")}
{p("The most valuable lessons were the uncomfortable ones: the flaw no tool could see (IDOR), the rule that silently never worked, and the alert that did not fire on a fresh install. Each of them is now documented, fixed or monitored — which is the honest outcome of a DevSecOps approach: not the absence of risk, but risk that is visible, measured and owned.")}
<h2>Next steps</h2>
{ul(["Rate limiting and account lock-out on authentication.", "Central log storage (Loki) and alert routing to an on-call channel.",
     "Image signing and verification at admission (Cosign + Kyverno image policies).", "Encrypted secrets at rest (etcd encryption or a vault).",
     "Automated authorisation tests for object ownership, to cover the class of bug no scanner found."])}
""")

# --------------------------------------------------------------------------- appendices
aA = section("A", "Live demonstration script", "aA", f"""
<div class="timeline">
 <div class="step"><b>The pipeline blocks.</b> Show the pipelines of <code>demo/v0-gate</code> and <code>demo/secret-pushed</code> (red) and <code>main</code> (green). Optionally push a branch with a hard-coded key live and watch Gitleaks fail it.</div>
 <div class="step"><b>The application is hardened.</b> <code>kubectl -n helpdesk get pods</code>, then <code>kubectl apply -f k8s/admission-tests/bad-deployment.yaml</code> → refused by Kyverno.</div>
 <div class="step"><b>One detection.</b> Run <code>scripts/incident-drill.ps1</code> (or search <code>') OR 1=1--</code> at http://localhost:8088), show the JSON log line and its request_id, the alert in Alertmanager (http://localhost:9093) and the Grafana dashboard (http://localhost:3000).</div>
 <div class="step"><b>No regression.</b> <code>scripts/verify-fixes.ps1 -Base http://localhost:8088</code> → 9 × OK.</div>
</div>
""")
aB = section("B", "Repository map and reproduction", "aB", f"""
{table(["Path", "Content"], [
    ["`app/`", "Flask application; `observability.py` (logs, metrics), `security.py` (CSRF, headers, detection)"],
    ["`Dockerfile`, `docker/entrypoint.py`, `gunicorn.conf.py`", "hardened image and start-up"],
    ["`.gitlab-ci.yml`, `.semgrep.yml`, `.gitleaks.toml`, `SECURITY-POLICY.md`", "pipeline, custom rules, blocking policy"],
    ["`k8s/`", "namespace, RBAC, workloads, NetworkPolicy, Kyverno policy, admission tests"],
    ["`monitoring/`", "Prometheus stack values, PodMonitor, alert rules, Grafana dashboard"],
    ["`scripts/`", "`new-env`, `deploy-kind`, `verify-fixes`, `verify-k8s`, `incident-drill`, `dast/run_zap.py`"],
    ["`docs/`", "flaws, threat model, secrets incident, response plan, `evidence/` (outputs, screenshots, ZAP reports)"],
], [42, 58])}
{code('''.\\scripts\\new-env.ps1              # local secrets (.env, never committed)
docker compose up -d --build         # local stack on http://localhost:5000
.\\scripts\\deploy-kind.ps1           # kind + Calico + Kyverno + monitoring + app (http://localhost:8088)
.\\scripts\\verify-fixes.ps1 -Base http://localhost:8088
.\\scripts\\verify-k8s.ps1
.\\scripts\\incident-drill.ps1''', "Reproduce everything (PowerShell)")}
""")
aC = section("C", "Declaration of AI assistance", "aC", f"""
{p("In line with §6 of the project specification, we declare that an AI assistant (Claude, by Anthropic) was used during this project to help write application code, pipeline and infrastructure configuration, scripts, documentation and this report. Its contributions are also visible in the repository's commit history.")}
{p("Every result presented here was validated by execution rather than taken on trust: the pipelines, scans, admission tests, network tests and incident drill were run, and their outputs are preserved in `docs/evidence/`. The team is responsible for the content of this report.")}
""")

# --------------------------------------------------------------------------- render
doc = f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>HelpDesk — Security Report</title>
<style>{CSS}</style></head><body>
{cover}{toc}{s1}{s2}{s3}{s4}{s5}{s6}{s7}{s8}{s9}{s10}{s11}{s12}{aA}{aB}{aC}
</body></html>"""

OUT.parent.mkdir(parents=True, exist_ok=True)
(ROOT / "livrables" / "prive").mkdir(parents=True, exist_ok=True)
(ROOT / "livrables" / "prive" / "report_preview.html").write_text(doc, encoding="utf-8")
HTML(string=doc, base_url=str(ROOT)).write_pdf(str(OUT))
print("written", OUT, OUT.stat().st_size, "bytes")
