// Small helpers on top of docx-js shared by the report and the guide.
const fs = require("fs");
const path = require("path");
const {
  Paragraph, TextRun, HeadingLevel, Table, TableRow, TableCell, WidthType,
  ShadingType, AlignmentType, ImageRun, BorderStyle, PageBreak, LevelFormat, LineRuleType,
} = require("docx");

const FONT = "Calibri";
const MONO = "Consolas";
const ACCENT = "1F3864";
const CONTENT_WIDTH = 9638; // A4 (11906) minus 2 x 1134 DXA (2 cm) margins

const styles = {
  default: { document: { run: { font: FONT, size: 22 }, paragraph: { spacing: { after: 100, line: 276, lineRule: LineRuleType.AUTO } } } },
  paragraphStyles: [
    { id: "Title", name: "Title", basedOn: "Normal", run: { font: FONT, size: 40, bold: true, color: ACCENT },
      paragraph: { spacing: { before: 0, after: 200, line: 300, lineRule: LineRuleType.AUTO }, keepNext: true } },
    { id: "Heading1", name: "Heading 1", basedOn: "Normal", next: "Normal", quickFormat: true,
      run: { font: FONT, size: 32, bold: true, color: ACCENT },
      paragraph: { spacing: { before: 360, after: 140 }, keepNext: true, outlineLevel: 0 } },
    { id: "Heading2", name: "Heading 2", basedOn: "Normal", next: "Normal", quickFormat: true,
      run: { font: FONT, size: 26, bold: true, color: "2E5395" },
      paragraph: { spacing: { before: 240, after: 100 }, keepNext: true, outlineLevel: 1 } },
    { id: "Heading3", name: "Heading 3", basedOn: "Normal", next: "Normal", quickFormat: true,
      run: { font: FONT, size: 23, bold: true, color: "404040" },
      paragraph: { spacing: { before: 180, after: 80 }, keepNext: true, outlineLevel: 2 } },
    { id: "Caption", name: "Caption", basedOn: "Normal",
      run: { font: FONT, size: 18, italics: true, color: "595959" },
      paragraph: { spacing: { before: 60, after: 200 }, alignment: AlignmentType.CENTER } },
  ],
};

const numbering = {
  config: [
    { reference: "bullets", levels: [
      { level: 0, format: LevelFormat.BULLET, text: "•", alignment: AlignmentType.LEFT,
        style: { paragraph: { indent: { left: 540, hanging: 270 } } } },
      { level: 1, format: LevelFormat.BULLET, text: "–", alignment: AlignmentType.LEFT,
        style: { paragraph: { indent: { left: 1080, hanging: 270 } } } } ] },
    { reference: "steps", levels: [
      { level: 0, format: LevelFormat.DECIMAL, text: "%1.", alignment: AlignmentType.LEFT,
        style: { paragraph: { indent: { left: 540, hanging: 300 } } } } ] },
  ],
};

// "**bold**" and "`code`" inline markup -> TextRuns
function runs(text, base = {}) {
  const out = [];
  const re = /(\*\*[^*]+\*\*|`[^`]+`)/g;
  let last = 0, m;
  while ((m = re.exec(text)) !== null) {
    if (m.index > last) out.push(new TextRun({ text: text.slice(last, m.index), ...base }));
    const tok = m[0];
    if (tok.startsWith("**")) out.push(new TextRun({ text: tok.slice(2, -2), bold: true, ...base }));
    else out.push(new TextRun({ text: tok.slice(1, -1), font: MONO, size: 20, ...base }));
    last = m.index + tok.length;
  }
  if (last < text.length) out.push(new TextRun({ text: text.slice(last), ...base }));
  return out;
}

const title = (t) => new Paragraph({ style: "Title", children: [new TextRun(t)] });
const h1 = (t) => new Paragraph({ heading: HeadingLevel.HEADING_1, children: [new TextRun(t)] });
const h2 = (t) => new Paragraph({ heading: HeadingLevel.HEADING_2, children: [new TextRun(t)] });
const h3 = (t) => new Paragraph({ heading: HeadingLevel.HEADING_3, children: [new TextRun(t)] });
const p = (t, opts = {}) => new Paragraph({ children: runs(t), ...opts });
const bullets = (items, level = 0) => items.map((t) => new Paragraph({ numbering: { reference: "bullets", level }, children: runs(t) }));
let stepsInstance = 0;   // each numbered list restarts at 1
const steps = (items) => {
  const instance = ++stepsInstance;
  return items.map((t) => new Paragraph({ numbering: { reference: "steps", level: 0, instance }, children: runs(t) }));
};
const pageBreak = () => new Paragraph({ children: [new PageBreak()] });

function note(text, fill = "EAF1FB", border = "2E5395") {
  return new Paragraph({
    children: runs(text),
    shading: { type: ShadingType.CLEAR, color: "auto", fill },
    border: { left: { style: BorderStyle.SINGLE, size: 18, color: border, space: 8 } },
    spacing: { before: 120, after: 160 },
    indent: { left: 120, right: 120 },
  });
}

function code(lines, maxLines = 60) {
  const arr = (Array.isArray(lines) ? lines : String(lines).split(/\r?\n/)).slice(0, maxLines);
  return arr.map((line, i) => new Paragraph({
    children: [new TextRun({ text: line.length ? line : " ", font: MONO, size: 16 })],
    shading: { type: ShadingType.CLEAR, color: "auto", fill: "F2F2F2" },
    spacing: { before: i === 0 ? 80 : 0, after: i === arr.length - 1 ? 160 : 0, line: 240, lineRule: LineRuleType.AUTO },
    indent: { left: 120, right: 120 },
    keepLines: true,
  }));
}

function table(header, rows, widths) {
  const total = widths.reduce((a, b) => a + b, 0);
  const scale = CONTENT_WIDTH / total;
  const w = widths.map((x) => Math.floor(x * scale));
  w[w.length - 1] += CONTENT_WIDTH - w.reduce((a, b) => a + b, 0);
  const cell = (text, i, head) => new TableCell({
    width: { size: w[i], type: WidthType.DXA },
    shading: head ? { type: ShadingType.CLEAR, color: "auto", fill: ACCENT } : undefined,
    margins: { top: 50, bottom: 50, left: 90, right: 90 },
    children: String(text).split("\n").map((line) => new Paragraph({
      spacing: { after: 0 },
      children: runs(line, head ? { bold: true, color: "FFFFFF", size: 19 } : { size: 19 }),
    })),
  });
  return new Table({
    width: { size: CONTENT_WIDTH, type: WidthType.DXA },
    columnWidths: w,
    rows: [
      new TableRow({ tableHeader: true, children: header.map((h, i) => cell(h, i, true)) }),
      ...rows.map((r, ri) => new TableRow({ children: r.map((c, i) => {
        const tc = cell(c, i, false);
        return tc;
      }) })),
    ],
  });
}

function jpegSize(buf) {
  let i = 2;
  while (i < buf.length) {
    if (buf[i] !== 0xff) { i++; continue; }
    const marker = buf[i + 1];
    const len = buf.readUInt16BE(i + 2);
    if (marker >= 0xc0 && marker <= 0xc3) return { h: buf.readUInt16BE(i + 5), w: buf.readUInt16BE(i + 7) };
    i += 2 + len;
  }
  return { w: 1042, h: 726 };
}

function image(file, caption, maxWidth = 500) {
  if (!fs.existsSync(file)) return [p(`[missing screenshot: ${path.basename(file)}]`)];
  const data = fs.readFileSync(file);
  const { w, h } = jpegSize(data);
  const width = Math.min(maxWidth, w);
  const height = Math.round((h * width) / w);
  return [
    new Paragraph({ alignment: AlignmentType.CENTER, keepNext: true, spacing: { before: 120, after: 40, line: 240, lineRule: LineRuleType.AUTO },
      children: [new ImageRun({ type: "jpg", data, transformation: { width, height } })] }),
    new Paragraph({ style: "Caption", children: [new TextRun(caption)] }),
  ];
}

function readEvidence(file, filter) {
  if (!fs.existsSync(file)) return [`(fichier introuvable : ${path.basename(file)})`];
  let lines = fs.readFileSync(file, "utf8").replace(/^﻿/, "").split(/\r?\n/);
  if (filter) lines = lines.filter(filter);
  return lines;
}

module.exports = { FONT, ACCENT, CONTENT_WIDTH, styles, numbering, runs, title, h1, h2, h3, p, bullets,
  steps, pageBreak, note, code, table, image, readEvidence };
