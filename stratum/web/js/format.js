// Pure HTML escaping, BiDi sanitization, XSS-safe Markdown (h1..h6, nested lists, checklists,
// strikethrough, full emphasis, tables), zero-dep safe LaTeX/math typography, lint & preview helpers (Level 0).

export const MCP_APP_CSP =
  "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'none'; form-action 'none'; base-uri 'none';";

export const UI_PREVIEW_CSP =
  "default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; img-src data:; connect-src 'none'; form-action 'none'; base-uri 'none';";

const SECRET_BASENAMES = new Set([
  ".env", "credentials.json", "secrets.json", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", ".netrc", ".npmrc", ".pypirc",
]);
const SECRET_EXTS = new Set(["pem", "key", "p12", "pfx", "kdbx", "jks", "keystore"]);
const BINARY_NON_PREVIEW_EXTS = new Set([
  "zip", "tar", "gz", "tgz", "bz2", "xz", "7z", "rar", "pdf", "exe", "dll", "so", "dylib",
  "bin", "pyc", "pyo", "wasm", "sqlite", "sqlite3", "db", "wal", "shm", "ico", "woff", "woff2", "ttf", "otf",
  "mp3", "mp4", "mov", "avi", "mkv", "wav", "flac", "dmg", "iso",
]);

export function escapeHtml(str) {
  return String(str || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function topicAccentIndex(nodeId) {
  const id = String(nodeId || "").trim().toLowerCase();
  if (!id || id === "general") return null;
  let h = 0;
  for (let i = 0; i < id.length; i += 1) h = ((h << 5) - h + id.charCodeAt(i)) | 0;
  return Math.abs(h) % 4;
}

export function stripBidiForDisplay(str) {
  return String(str || "").replace(
    /[\u202a-\u202e\u2066-\u2069]/g,
    (ch) => "\\u" + ch.charCodeAt(0).toString(16).padStart(4, "0"),
  );
}

export function formatSafeToken(raw) {
  return String(raw === null || raw === undefined ? "" : raw).replace(
    /[\u0000-\u001f\u007f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g,
    (ch) => "\\u" + ch.charCodeAt(0).toString(16).padStart(4, "0"),
  );
}

export function formatSafeMultiline(raw) {
  return String(raw === null || raw === undefined ? "" : raw).replace(
    /[\u0000-\u0008\u000b-\u001f\u007f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g,
    (ch) => "\\u" + ch.charCodeAt(0).toString(16).padStart(4, "0"),
  );
}

export function formatMs(val) {
  const n = Number(val || 0);
  if (!Number.isFinite(n) || n <= 0) return "0ms";
  return n >= 1000 ? (n / 1000).toFixed(2) + "s" : Math.round(n) + "ms";
}

export function isNodeExternalTainted(node) {
  return Boolean(node && (node.is_external_tainted || Number(node.taint_level || 0) >= 3));
}

export function formatTaintSources(sources) {
  const list = Array.isArray(sources) ? sources.filter(Boolean) : [];
  return list.length ? list.join(", ") : "external source";
}

export function buildSandboxedSrcdoc(rawHtml, cspPolicy) {
  const cspMeta = '<meta http-equiv="Content-Security-Policy" content="' + (cspPolicy || MCP_APP_CSP) + '">';
  return '<!doctype html><meta charset="UTF-8">' + cspMeta + String(rawHtml || "");
}

export function appendThoughtDelta(existing, rawChunk) {
  const piece = rawChunk && typeof rawChunk === "object" ? String(rawChunk.text || "") : String(rawChunk || "");
  if (!piece) return String(existing || "");
  const prev = String(existing || "");
  if (prev && !/\n\s*$/.test(prev) && /^\s*\*\*\S/.test(piece)) {
    return prev + "\n\n" + piece.replace(/^\s+/, "");
  }
  return prev + piece;
}

// ---------------------------------------------------------------------------
// Zero-dependency XSS-safe LaTeX / Math Typography (operates on escaped text)
// ---------------------------------------------------------------------------

const MATH_SYMBOLS = {
  alpha: "&alpha;", beta: "&beta;", gamma: "&gamma;", delta: "&delta;", epsilon: "&epsilon;",
  varepsilon: "&epsilon;", zeta: "&zeta;", eta: "&eta;", theta: "&theta;", iota: "&iota;",
  kappa: "&kappa;", lambda: "&lambda;", mu: "&mu;", nu: "&nu;", xi: "&xi;", pi: "&pi;",
  rho: "&rho;", sigma: "&sigma;", tau: "&tau;", upsilon: "&upsilon;", phi: "&phi;",
  varphi: "&phi;", chi: "&chi;", psi: "&psi;", omega: "&omega;",
  Gamma: "&Gamma;", Delta: "&Delta;", Theta: "&Theta;", Lambda: "&Lambda;", Xi: "&Xi;",
  Pi: "&Pi;", Sigma: "&Sigma;", Phi: "&Phi;", Psi: "&Psi;", Omega: "&Omega;",
  le: "&le;", leq: "&le;", ge: "&ge;", geq: "&ge;", ne: "&ne;", neq: "&ne;",
  approx: "&approx;", equiv: "&equiv;", sim: "&sim;", pm: "&plusmn;", mp: "&#8723;",
  times: "&times;", cdot: "&middot;", div: "&divide;", infty: "&infin;",
  sum: "&sum;", prod: "&prod;", int: "&int;", partial: "&part;", nabla: "&nabla;",
  forall: "&forall;", exists: "&exist;", in: "&isin;", notin: "&notin;",
  subset: "&sub;", subseteq: "&sube;", supset: "&sup;", cup: "&cup;", cap: "&cap;",
  emptyset: "&empty;", to: "&rarr;", rightarrow: "&rarr;", leftarrow: "&larr;",
  Rightarrow: "&rArr;", Leftarrow: "&lArr;", Leftrightarrow: "&hArr;", iff: "&hArr;",
  ldots: "&hellip;", cdots: "&ctdot;", dots: "&hellip;", degree: "&deg;",
  land: "&and;", lor: "&or;", lnot: "&not;", neg: "&not;",
};

function readBalancedBraces(src, startIdx) {
  if (src[startIdx] !== "{") return null;
  let depth = 0;
  for (let i = startIdx; i < src.length; i += 1) {
    if (src[i] === "{") depth += 1;
    else if (src[i] === "}") {
      depth -= 1;
      if (depth === 0) return { content: src.slice(startIdx + 1, i), end: i + 1 };
    }
  }
  return null;
}

function formatMathEscaped(escapedTex) {
  let s = String(escapedTex || "").trim();
  if (!s) return "";
  s = s.replace(/\\(?:left|right|big|Big|bigg|Bigg)\b/g, "");
  s = s.replace(/\\[,;:!]/g, " ");
  s = s.replace(/\\(?:quad|qquad)\b/g, " &nbsp; ");
  s = s.replace(/\\(?:text|mathrm|operatorname|mathbf)\{([^{}]*)\}/g, '<span class="math-text">$1</span>');
  s = s.replace(/\\mathbb\{([A-Za-z])\}/g, '<span class="math-bb">$1</span>');

  // Expand \frac{num}{den} and \sqrt{body} safely (bounded passes)
  for (let pass = 0; pass < 4; pass += 1) {
    let changed = false;
    const fIdx = s.indexOf("\\frac{");
    if (fIdx !== -1) {
      const num = readBalancedBraces(s, fIdx + 5);
      const den = num ? readBalancedBraces(s, num.end) : null;
      if (num && den) {
        s = s.slice(0, fIdx) + '<span class="math-frac"><span class="math-num">' + formatMathEscaped(num.content) +
          '</span><span class="math-den">' + formatMathEscaped(den.content) + "</span></span>" + s.slice(den.end);
        changed = true;
      }
    }
    const rIdx = s.indexOf("\\sqrt{");
    if (rIdx !== -1) {
      const rad = readBalancedBraces(s, rIdx + 5);
      if (rad) {
        s = s.slice(0, rIdx) + '<span class="math-sqrt">&radic;<span class="math-radicand">' + formatMathEscaped(rad.content) + "</span></span>" + s.slice(rad.end);
        changed = true;
      }
    }
    if (!changed) break;
  }

  s = s.replace(/\\([A-Za-z]+)/g, (_m, name) => MATH_SYMBOLS[name] || name);
  s = s.replace(/\^\{([^{}]+)\}/g, "<sup>$1</sup>").replace(/\^([A-Za-z0-9+\-])/g, "<sup>$1</sup>");
  s = s.replace(/_\{([^{}]+)\}/g, "<sub>$1</sub>").replace(/_([A-Za-z0-9+\-])/g, "<sub>$1</sub>");
  s = s.replace(/[{}]/g, "");
  return s;
}

export function renderMathTex(rawTex, displayMode) {
  const escaped = stripBidiForDisplay(escapeHtml(String(rawTex || "").replace(/\u0000/g, "")));
  const formatted = formatMathEscaped(escaped);
  if (displayMode) return '<div class="md-math-block" data-math-block="true">' + formatted + "</div>";
  return '<span class="md-math-inline" data-math-inline="true">' + formatted + "</span>";
}

function applyEmphasis(str) {
  let s = str;
  s = s.replace(/\*\*\*([^*\n]+?)\*\*\*/g, "<strong><em>$1</em></strong>");
  s = s.replace(/(^|[\s(])___([^_\n]+?)___(?=$|[\s).,!?:;])/g, "$1<strong><em>$2</em></strong>");
  s = s.replace(/\*\*([^*\n]+?)\*\*/g, "<strong>$1</strong>");
  s = s.replace(/(^|[\s(])__([^_\n]+?)__(?=$|[\s).,!?:;])/g, "$1<strong>$2</strong>");
  s = s.replace(/~~([^~\n]+?)~~/g, "<del>$1</del>");
  s = s.replace(/(^|[\s(])\*([^*\s][^*\n]*?)\*(?=$|[\s).,!?:;])/g, "$1<em>$2</em>");
  s = s.replace(/(^|[\s(])_([^_\s][^_\n]*?)_(?=$|[\s).,!?:;])/g, "$1<em>$2</em>");
  return s;
}

function looksLikeInlineMath(inner) {
  const trimmed = String(inner || "");
  if (!trimmed || /^\s|\s$/.test(trimmed)) return false;
  // Reject plain currency amounts like "$5 and $20"
  if (/^\d[\d,.]*(?:\s|$)/.test(trimmed) && !/[\\^_=+\-*/<>()a-zA-Z]/.test(trimmed)) return false;
  return true;
}

export function renderInlineMarkdown(rawLine) {
  let s = stripBidiForDisplay(escapeHtml(String(rawLine || "").replace(/\u0000/g, "")));
  const codeSpans = [];
  s = s.replace(/`([^`\n]+)`/g, (_m, codeInner) => {
    const idx = codeSpans.length;
    codeSpans.push('<code class="md-code mono">' + codeInner + "</code>");
    return "\x00C" + idx + "\x00";
  });

  // Protect inline math ($...$ and \(...\)) BEFORE Markdown emphasis so * and _ never misfire
  const mathSpans = [];
  s = s.replace(/\\\((.+?)\\\)/g, (_m, inner) => {
    const idx = mathSpans.length;
    mathSpans.push('<span class="md-math-inline" data-math-inline="true">' + formatMathEscaped(inner) + "</span>");
    return "\x00M" + idx + "\x00";
  });
  let outInline = "";
  let pos = 0;
  while (pos < s.length) {
    const open = s.indexOf("$", pos);
    if (open === -1) { outInline += s.slice(pos); break; }
    if ((open > 0 && s[open - 1] === "\\") || s[open + 1] === "$") {
      outInline += s.slice(pos, open + 1);
      pos = open + 1;
      continue;
    }
    const close = s.indexOf("$", open + 1);
    if (close === -1) { outInline += s.slice(pos); break; }
    const inner = s.slice(open + 1, close);
    const nextChar = s[close + 1] || "";
    if (nextChar !== "$" && !/\d/.test(nextChar) && looksLikeInlineMath(inner)) {
      const idx = mathSpans.length;
      mathSpans.push('<span class="md-math-inline" data-math-inline="true">' + formatMathEscaped(inner) + "</span>");
      outInline += s.slice(pos, open) + "\x00M" + idx + "\x00";
      pos = close + 1;
    } else {
      outInline += s.slice(pos, open + 1);
      pos = open + 1;
    }
  }
  s = outInline;

  const linkSpans = [];
  s = s.replace(/(!)?\[([^\]\n]+)\]\(([^)\s\n]+)\)/g, (full, bang, label, rawUrl) => {
    if (bang === "!") return full;
    const decodedHref = rawUrl.replace(/&amp;/g, "&");
    if (/[\u0000-\u001f\u007f\s\u202a-\u202e\u2066-\u2069]/.test(decodedHref)) return full;
    try {
      const parsed = new URL(decodedHref);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return full;
      const idx = linkSpans.length;
      linkSpans.push(
        '<a class="md-link" href="' + escapeHtml(parsed.href) +
        '" target="_blank" rel="noopener noreferrer nofollow">' + applyEmphasis(label) + "</a>",
      );
      return "\x00L" + idx + "\x00";
    } catch (_err) {
      return full;
    }
  });

  s = applyEmphasis(s);
  s = s.replace(/\x00L(\d+)\x00/g, (_m, idxStr) => linkSpans[Number(idxStr)] || "");
  s = s.replace(/\x00M(\d+)\x00/g, (_m, idxStr) => mathSpans[Number(idxStr)] || "");
  return s.replace(/\x00C(\d+)\x00/g, (_m, idxStr) => codeSpans[Number(idxStr)] || "");
}

function parseListBlock(lines, startIdx) {
  const listRe = /^(\s*)(?:([-*+])|(\d+)\.)\s+(.*)$/;
  const stack = [];
  const rootParts = [];
  let i = startIdx;

  const closeTo = (targetIndent, nextTag) => {
    while (stack.length > 0) {
      const top = stack[stack.length - 1];
      if (top.indent > targetIndent || (top.indent === targetIndent && nextTag && top.tag !== nextTag)) {
        const popped = stack.pop();
        const html = "<" + popped.tag + ' class="md-list">' + popped.items.map((it) => "<li" + (it.cls ? ' class="' + it.cls + '"' : "") + ">" + it.html + "</li>").join("") + "</" + popped.tag + ">";
        if (stack.length > 0 && stack[stack.length - 1].items.length > 0) {
          stack[stack.length - 1].items[stack[stack.length - 1].items.length - 1].html += html;
        } else {
          rootParts.push(html);
        }
      } else {
        break;
      }
    }
  };

  while (i < lines.length) {
    const m = lines[i].match(listRe);
    if (!m) break;
    const indent = m[1].replace(/\t/g, "  ").length;
    const tag = m[3] ? "ol" : "ul";
    let body = m[4];
    let cls = "";
    const chk = tag === "ul" ? body.match(/^\[([ xX])\]\s+(.*)$/) : null;
    if (chk) {
      cls = "md-task-item";
      const checked = chk[1].toLowerCase() === "x";
      body = '<input type="checkbox" class="md-task-chk" disabled' + (checked ? " checked" : "") + "><span>" + renderInlineMarkdown(chk[2]) + "</span>";
    } else {
      body = renderInlineMarkdown(body);
    }
    closeTo(indent, tag);
    if (!stack.length || stack[stack.length - 1].indent < indent) {
      stack.push({ indent, tag, items: [] });
    }
    stack[stack.length - 1].items.push({ cls, html: body });
    i += 1;
  }
  closeTo(-1, null);
  return { html: rootParts.join(""), nextIdx: i };
}

export function renderMarkdown(rawText) {
  const cleaned = String(rawText || "").replace(/\u0000/g, "").replace(/\r\n?/g, "\n");
  if (!cleaned.trim()) return "";
  const lines = cleaned.split("\n");
  const out = [];
  let i = 0;

  const isTableSep = (ln) => /^\|?\s*:?-{3,}:?\s*(?:\|\s*:?-{3,}:?\s*)+\|?\s*$/.test(ln);
  const parseCells = (ln) => ln.replace(/^\|/, "").replace(/\|$/, "").split("|").map((c) => c.trim());
  const blockStartRe = /^(?:```|#{1,6}\s+|(?:---|___|\*\*\*)\s*$|>\s?|\s*[-*+]\s+|\s*\d+\.\s+|\$\$|\\\[)/;

  while (i < lines.length) {
    const prevI = i;
    const line = lines[i];
    if (!line.trim()) { i += 1; continue; }

    // Block math: $$...$$ or \[...\]
    const trimmed = line.trim();
    if (trimmed.startsWith("$$")) {
      if (trimmed.length > 4 && trimmed.endsWith("$$")) {
        out.push(renderMathTex(trimmed.slice(2, -2), true));
        i += 1;
        continue;
      }
      const mLines = [trimmed.slice(2)];
      i += 1;
      while (i < lines.length && !lines[i].trim().endsWith("$$")) { mLines.push(lines[i]); i += 1; }
      if (i < lines.length) { mLines.push(lines[i].trim().slice(0, -2)); i += 1; }
      out.push(renderMathTex(mLines.join(" "), true));
      continue;
    }
    if (trimmed.startsWith("\\[")) {
      if (trimmed.endsWith("\\]") && trimmed.length > 4) {
        out.push(renderMathTex(trimmed.slice(2, -2), true));
        i += 1;
        continue;
      }
      const mLines = [trimmed.slice(2)];
      i += 1;
      while (i < lines.length && !lines[i].trim().endsWith("\\]")) { mLines.push(lines[i]); i += 1; }
      if (i < lines.length) { mLines.push(lines[i].trim().slice(0, -2)); i += 1; }
      out.push(renderMathTex(mLines.join(" "), true));
      continue;
    }

    const fence = line.match(/^```(.*)$/);
    if (fence) {
      const firstTok = String(fence[1] || "").trim().split(/\s+/)[0] || "";
      const lang = /^[a-z0-9_+#.-]{1,24}$/i.test(firstTok) ? firstTok : "text";
      const codeLines = [];
      i += 1;
      while (i < lines.length && !/^```\s*$/.test(lines[i])) { codeLines.push(lines[i]); i += 1; }
      if (i < lines.length && /^```\s*$/.test(lines[i])) i += 1;
      out.push(
        '<div class="md-code-wrap"><div class="md-code-head"><span class="mono">' + escapeHtml(lang) +
        '</span><button type="button" class="action-link" data-copy-code="true">Copy</button></div>' +
        '<pre class="md-pre mono"><code>' + escapeHtml(formatSafeMultiline(codeLines.join("\n"))) + "</code></pre></div>",
      );
      continue;
    }

    const head = line.match(/^(#{1,6})\s+(.*)$/);
    if (head) {
      const lvl = head[1].length;
      const tag = lvl === 1 ? "h3" : lvl === 2 ? "h4" : lvl === 3 ? "h5" : "h6";
      const hText = head[2].trim();
      out.push(hText
        ? "<" + tag + ' class="md-' + tag + '">' + renderInlineMarkdown(hText) + "</" + tag + ">"
        : '<p class="md-p">' + renderInlineMarkdown(line) + "</p>");
      i += 1;
      continue;
    }

    if (/^(?:---|___|\*\*\*)\s*$/.test(line)) { out.push('<hr class="md-hr">'); i += 1; continue; }

    if (line.indexOf("|") !== -1 && i + 1 < lines.length && isTableSep(lines[i + 1])) {
      const headerCells = parseCells(line);
      i += 2;
      const bodyRows = [];
      while (i < lines.length && lines[i].trim() && lines[i].indexOf("|") !== -1) {
        bodyRows.push(parseCells(lines[i]));
        i += 1;
      }
      const thead = "<thead><tr>" + headerCells.map((c) => "<th>" + renderInlineMarkdown(c) + "</th>").join("") + "</tr></thead>";
      const tbody = "<tbody>" + bodyRows.map((r) => "<tr>" + r.map((c) => "<td>" + renderInlineMarkdown(c) + "</td>").join("") + "</tr>").join("") + "</tbody>";
      out.push('<div class="md-table-wrap"><table class="md-table">' + thead + tbody + "</table></div>");
      continue;
    }

    if (/^>\s?/.test(line)) {
      const qLines = [];
      while (i < lines.length && /^>\s?/.test(lines[i])) {
        qLines.push(renderInlineMarkdown(lines[i].replace(/^>\s?/, "")));
        i += 1;
      }
      out.push('<blockquote class="md-quote">' + qLines.join("<br>") + "</blockquote>");
      continue;
    }

    if (/^\s*(?:[-*+]|\d+\.)\s+/.test(line)) {
      const res = parseListBlock(lines, i);
      out.push(res.html);
      i = res.nextIdx;
      continue;
    }

    const pLines = [];
    while (i < lines.length && lines[i].trim() && !blockStartRe.test(lines[i])) {
      if (lines[i].indexOf("|") !== -1 && i + 1 < lines.length && isTableSep(lines[i + 1])) break;
      pLines.push(renderInlineMarkdown(lines[i]));
      i += 1;
    }
    if (pLines.length) out.push('<p class="md-p">' + pLines.join("<br>") + "</p>");
    if (i === prevI) { out.push('<p class="md-p">' + renderInlineMarkdown(lines[i]) + "</p>"); i += 1; }
  }
  return out.join("");
}

export function clientPreviewLint(content, kind) {
  const errors = [];
  const warnings = [];
  const text = String(content || "");
  if (!text.trim()) {
    errors.push({ line: 1, code: "empty_body", message: "Prompt text cannot be empty." });
    return { ok: false, errors, warnings };
  }
  text.split("\n").forEach((ln, idx) => {
    if (ln.indexOf("\u2014") !== -1) {
      errors.push({ line: idx + 1, code: "em_dash", message: "Replace em dashes with hyphens, colons, or short sentences." });
    }
    if (/[\u200b\u202a-\u202e\u2066-\u2069]/.test(ln)) {
      errors.push({ line: idx + 1, code: "bidi_control", message: "Remove hidden control or directional characters." });
    }
  });
  if (kind === "persona") {
    if (!/^---\s*\n[\s\S]*?\bslug\s*:/m.test(text) || !/^---\s*\n[\s\S]*?\bname\s*:/m.test(text)) {
      errors.push({ line: 1, code: "missing_frontmatter", message: "Include frontmatter with slug and name at the top." });
    }
  }
  return { ok: errors.length === 0, errors, warnings };
}

export function renderLintItemsHtml(lint) {
  if (!lint) return "";
  const rows = [];
  (lint.errors || []).forEach((e) => {
    const prefix = e.line ? "Line " + e.line + ": " : "";
    rows.push('<li class="detail-item" data-severity="error"><span><strong>Must fix:</strong> ' + escapeHtml(prefix + (e.message || e.code || "Invalid input")) + "</span></li>");
  });
  (lint.warnings || []).forEach((w) => {
    const prefix = w.line ? "Line " + w.line + ": " : "";
    rows.push('<li class="detail-item" data-severity="warning"><span><strong>Tip:</strong> ' + escapeHtml(prefix + (w.message || w.code || "Advisory")) + "</span></li>");
  });
  return rows.join("");
}

export function isPreviewablePath(relPath) {
  const raw = String(relPath || "").trim();
  if (!raw || raw.startsWith("/") || raw.includes("..") || raw.includes("\0")) return false;
  const parts = raw.split("/").filter(Boolean);
  if (!parts.length) return false;
  const base = parts[parts.length - 1].toLowerCase();
  if (SECRET_BASENAMES.has(base) || base.startsWith(".env.")) return false;
  if (parts.some((seg) => seg === ".git" || seg === ".ssh" || seg === ".aws")) return false;
  const dotIdx = base.lastIndexOf(".");
  if (dotIdx > 0 && dotIdx < base.length - 1) {
    const ext = base.slice(dotIdx + 1);
    if (SECRET_EXTS.has(ext) || BINARY_NON_PREVIEW_EXTS.has(ext)) return false;
  }
  return true;
}

export function previewFileCaption(relPath) {
  const raw = String(relPath || "").toLowerCase();
  if (raw.endsWith(".html") || raw.endsWith(".htm")) return "Interactive preview ready";
  if (/\.(?:svg|png|jpe?g|webp|gif)$/.test(raw)) return "Image preview ready";
  if (raw.endsWith(".md") || raw.endsWith(".markdown")) return "Markdown preview ready";
  if (raw.endsWith(".json")) return "JSON preview ready";
  return "Code & text preview ready";
}

export function formatToolTargetFromArgs(_toolName, args) {
  if (!args || typeof args !== "object") return "";
  const cand = args.path || args.file_path || args.command || args.query || args.pattern || args.url || args.note_id || "";
  const text = formatSafeToken(String(cand || "")).trim();
  return text.length > 80 ? text.slice(0, 77) + "..." : text;
}

export async function parseSseStream(res, onEvent, onError) {
  const reader = res.body.getReader();
  const decoder = new TextDecoder("utf-8");
  let buffer = "";
  let eventName = "message";
  let eventId = "";
  let dataLines = [];

  const flush = () => {
    if (!dataLines.length) {
      eventName = "message";
      eventId = "";
      return;
    }
    const ev = eventName;
    const evId = eventId;
    const raw = dataLines.join("\n").trim();
    dataLines = [];
    eventName = "message";
    eventId = "";
    if (!raw) return;
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch (parseErr) {
      console.error("[SSE parse error]", ev, raw.slice(0, 240), parseErr);
      if (onError) onError("Stream parse error (" + ev + "): " + parseErr.message);
      return;
    }
    try {
      onEvent(ev, parsed, evId);
    } catch (handlerErr) {
      console.error("[SSE handler error]", ev, parsed, handlerErr);
      if (onError) onError("Stream update error (" + ev + "): " + ((handlerErr && handlerErr.message) || String(handlerErr)));
    }
  };

  const drainLines = () => {
    let nlIdx = buffer.indexOf("\n");
    while (nlIdx !== -1) {
      const line = buffer.slice(0, nlIdx).replace(/\r$/, "");
      buffer = buffer.slice(nlIdx + 1);
      if (!line) flush();
      else if (line.startsWith(":")) { /* SSE comment */ }
      else if (line.startsWith("id:")) eventId = line.slice(3).trim();
      else if (line.startsWith("event:")) eventName = line.slice(6).trim();
      else if (line.startsWith("data:")) dataLines.push(line.slice(5).replace(/^ /, ""));
      nlIdx = buffer.indexOf("\n");
    }
  };

  while (true) {
    const { done, value } = await reader.read();
    if (done) {
      buffer += decoder.decode();
      if (buffer) buffer += "\n";
      drainLines();
      flush();
      break;
    }
    buffer += decoder.decode(value, { stream: true });
    drainLines();
  }
}

export const SAFE_RASTER_MIMES = new Set(["image/png", "image/jpeg", "image/webp"]);
export const MEDIA_MAX_IMAGE_BYTES = 5 * 1024 * 1024;
export const MEDIA_MAX_PDF_BYTES = 10 * 1024 * 1024;
export const MEDIA_MAX_TEXT_BYTES = 512 * 1024;
export const MEDIA_MAX_TURN_ITEMS = 6;
export const MEDIA_MAX_TURN_BYTES = 16 * 1024 * 1024;

const MEDIA_EXT_MIMES = { png: "image/png", jpg: "image/jpeg", jpeg: "image/jpeg", webp: "image/webp", pdf: "application/pdf" };
const UNSUPPORTED_BINARY_EXTS = new Set([
  "gif", "bmp", "ico", "tif", "tiff", "heic", "heif", "avif", "zip", "tar", "gz", "tgz", "rar", "7z", "exe", "dmg", "pkg", "bin",
  "mp4", "mov", "avi", "mkv", "webm", "mp3", "wav", "m4a", "flac", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "woff", "woff2", "ttf", "otf",
]);

export function formatByteSize(byteSize) {
  const bytes = Number(byteSize || 0);
  if (!Number.isFinite(bytes) || bytes <= 0) return "";
  if (bytes >= 1024 * 1024) return (bytes / (1024 * 1024)).toFixed(1) + " MB";
  if (bytes >= 1024) return (bytes / 1024).toFixed(1) + " KB";
  return Math.round(bytes) + " B";
}

export function classifyLocalFile(file) {
  if (!file || typeof file !== "object") return { kind: "rejected", error: "No file selected." };
  const name = String(file.name || "attached-file").trim();
  const size = Number(file.size || 0);
  const rawType = String(file.type || "").trim().toLowerCase();
  const dotIdx = name.lastIndexOf(".");
  const ext = dotIdx > 0 ? name.slice(dotIdx + 1).toLowerCase() : "";
  if (size <= 0) return { kind: "rejected", error: "Selected file is empty." };
  if (ext === "svg" || rawType === "image/svg+xml") {
    return { kind: "rejected", error: "SVG images are not supported. Attach a PNG, JPEG, WebP image, or PDF document instead." };
  }
  const extMime = MEDIA_EXT_MIMES[ext] || "";
  if (extMime || SAFE_RASTER_MIMES.has(rawType) || rawType === "application/pdf") {
    const isPdf = extMime === "application/pdf" || rawType === "application/pdf";
    const limit = isPdf ? MEDIA_MAX_PDF_BYTES : MEDIA_MAX_IMAGE_BYTES;
    if (size > limit) {
      return { kind: "rejected", error: isPdf ? "PDF is larger than 10 MB. Trim or split it before attaching." : "Image is larger than 5 MB. Resize or compress it before attaching." };
    }
    return { kind: "media", docType: isPdf ? "pdf" : "image", mimeType: rawType || extMime };
  }
  if (UNSUPPORTED_BINARY_EXTS.has(ext) || /^(?:image|video|audio)\//.test(rawType) || rawType === "application/zip" || rawType === "application/octet-stream") {
    return { kind: "rejected", error: "Unsupported file type. Attach a PNG, JPEG, WebP image, PDF document, or plain text/code file." };
  }
  if (size > MEDIA_MAX_TEXT_BYTES) {
    return { kind: "rejected", error: "Attached file is larger than 512 KB. Reference it from the workspace instead." };
  }
  return { kind: "text", docType: "text", mimeType: rawType || "text/plain" };
}

export function extractClipboardFiles(clipboardData) {
  if (!clipboardData) return [];
  const out = [];
  const seen = new Set();
  const add = (f) => {
    if (!f) return;
    const key = String(f.name || "") + ":" + Number(f.size || 0) + ":" + String(f.type || "");
    if (seen.has(key)) return;
    seen.add(key);
    out.push(f);
  };
  const files = clipboardData.files;
  if (files && files.length) { for (let i = 0; i < files.length; i += 1) add(files[i]); }
  const items = clipboardData.items;
  if (items && items.length) {
    for (let i = 0; i < items.length; i += 1) {
      if (items[i] && items[i].kind === "file" && typeof items[i].getAsFile === "function") add(items[i].getAsFile());
    }
  }
  return out;
}
