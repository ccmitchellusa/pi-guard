// SPDX-License-Identifier: MIT
// shell.js: a small POSIX/bash command parser for pi-guard (no dependencies).
//
// It does not run anything. It turns a command string into a flat list of simple commands, in source order,
// including every command nested in $( ), backticks, <( ), >( ), subshells, groups, function bodies, loops,
// if/case bodies and here-doc bodies that undergo expansion. Each word keeps its literal value (quotes
// removed, $'..' decoded) and flags that say whether the shell would change it at run time (expansions,
// globs, braces, tilde). The guard treats anything it cannot model as dynamic, and denies on parse errors.

const OPS = ["<<<", "<<-", "&>>", ";;&", "&&", "||", "|&", ";;", ";&", "<<", ">>", "<&", ">&", "<>", ">|", "&>", "((", ";", "&", "|", "<", ">", "(", ")", "\n"];
const SEPARATORS = new Set([";", "&", "&&", "||", "|", "|&", "\n", "(", ")", ";;", ";&", ";;&", "((",]);
const REDIRS = new Set(["<", ">", ">>", ">|", "<>", "<&", ">&", "&>", "&>>", "<<", "<<-", "<<<"]);
const RESERVED_PREFIX = new Set(["if", "then", "else", "elif", "do", "while", "until", "!", "{", "}", "time", "fi", "done", "esac"]);
const MAX_DEPTH = 8;

export class ShellParseError extends Error {}

function decodeAnsiC(s) {
  let out = "";
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c !== "\\") { out += c; continue; }
    const n = s[++i];
    const simple = { n: "\n", t: "\t", r: "\r", a: "\x07", b: "\b", e: "\x1b", E: "\x1b", f: "\f", v: "\v", "\\": "\\", "'": "'", '"': '"', "?": "?" };
    if (n in simple) { out += simple[n]; continue; }
    if (n === "x") { const m = /^[0-9a-fA-F]{1,2}/.exec(s.slice(i + 1)); if (m) { out += String.fromCharCode(parseInt(m[0], 16)); i += m[0].length; } else out += "\\x"; continue; }
    if (n === "u" || n === "U") { const m = new RegExp(`^[0-9a-fA-F]{1,${n === "u" ? 4 : 8}}`).exec(s.slice(i + 1)); if (m) { out += String.fromCodePoint(parseInt(m[0], 16)); i += m[0].length; } else out += "\\" + n; continue; }
    if (/[0-7]/.test(n ?? "")) { const m = /^[0-7]{1,3}/.exec(s.slice(i)); out += String.fromCharCode(parseInt(m[0], 8)); i += m[0].length - 1; continue; }
    if (n === "c") { const ch = s[++i] ?? ""; out += String.fromCharCode(ch.toUpperCase().charCodeAt(0) ^ 64); continue; }
    out += "\\" + (n ?? "");
  }
  return out;
}

class Lexer {
  constructor(src, depth, sink) {
    this.s = src; this.i = 0; this.depth = depth; this.sink = sink; // sink: collects nested commands
    this.pendingHeredocs = [];
  }
  peek(k = 0) { return this.s[this.i + k]; }
  eof() { return this.i >= this.s.length; }

  nested(src) {
    if (this.sink === null) return; // scan-only lexer (finding the end of a $( ... ))
    if (this.depth + 1 > MAX_DEPTH) throw new ShellParseError("commands are nested too deeply");
    const r = parseInternal(src, this.depth + 1);
    this.sink.push(...r);
  }

  // Read a balanced $( ... ) body starting after "$(" (or "<(" / ">("); returns the inner source.
  readParenBody() {
    const start = this.i;
    // Use a nested lexer in "stop at unmatched )" mode to find the end correctly (quotes, nested parens, case).
    const sub = new Lexer(this.s, this.depth + 1, null);
    sub.i = this.i;
    let depth = 0;
    for (;;) {
      const t = sub.next(true);
      if (t === null) throw new ShellParseError("unterminated $( ... )");
      if (t.type === "op" && t.op === "(") depth++;
      else if (t.type === "op" && t.op === "((") depth += 2;
      else if (t.type === "op" && t.op === ")") { if (depth === 0) break; depth--; }
    }
    this.i = sub.i;
    return this.s.slice(start, this.i - 1);
  }

  readBacktick() { // after the opening `
    let body = "";
    for (;;) {
      if (this.eof()) throw new ShellParseError("unterminated backtick");
      const c = this.s[this.i++];
      if (c === "`") break;
      if (c === "\\" && ["`", "\\", "$"].includes(this.peek())) { body += this.s[this.i++]; continue; }
      body += c;
    }
    return body;
  }

  readBraceParam() { // after "${"; returns inner text, parses nested $( ) and backticks
    let depth = 1, body = "";
    while (depth > 0) {
      if (this.eof()) throw new ShellParseError("unterminated ${ ... }");
      const c = this.s[this.i];
      if (c === "\\") { body += c + (this.s[this.i + 1] ?? ""); this.i += 2; continue; }
      if (c === "'") { const e = this.s.indexOf("'", this.i + 1); if (e < 0) throw new ShellParseError("unterminated quote"); body += this.s.slice(this.i, e + 1); this.i = e + 1; continue; }
      if (c === '"') { this.i++; const w = { parts: "", dynamic: false, subs: [], vars: [] }; this.readDouble(w); body += '"' + w.parts + '"'; continue; }
      if (c === "$" && this.s[this.i + 1] === "(") { this.i += 2; const inner = this.readParenBody(); this.nested(inner); body += "$(" + inner + ")"; continue; }
      if (c === "`") { this.i++; const inner = this.readBacktick(); this.nested(inner); body += "`" + inner + "`"; continue; }
      if (c === "$" && this.s[this.i + 1] === "{") { depth++; body += "${"; this.i += 2; continue; }
      if (c === "}") { depth--; this.i++; if (depth > 0) body += c; continue; }
      body += c; this.i++;
    }
    return body;
  }

  // Dollar expansion in unquoted or double-quoted context. Appends to word, marks dynamic.
  readDollar(w) { // at "$"
    const n = this.s[this.i + 1];
    if (n === "(" && this.s[this.i + 2] === "(") { // arithmetic $(( ))
      this.i += 3;
      let depth = 2, body = "";
      while (depth > 0) {
        if (this.eof()) throw new ShellParseError("unterminated $(( ))");
        const c = this.s[this.i];
        if (c === "$" && this.s[this.i + 1] === "(" && this.s[this.i + 2] !== "(") { this.i += 2; const inner = this.readParenBody(); this.nested(inner); continue; }
        if (c === "`") { this.i++; this.nested(this.readBacktick()); continue; }
        if (c === "(") depth++; else if (c === ")") depth--;
        if (depth > 0) body += c;
        this.i++;
      }
      w.dynamic = true; w.parts += "\u0000"; w.subs.push("$((" + body + "))");
      for (const m of body.matchAll(/[A-Za-z_]\w*/g)) w.vars.push(m[0]);
      return;
    }
    if (n === "(") { this.i += 2; const inner = this.readParenBody(); this.nested(inner); w.dynamic = true; w.cmdsub = true; w.parts += "\u0000"; w.subs.push(inner); return; }
    if (n === "{") { this.i += 2; const inner = this.readBraceParam(); w.dynamic = true; w.parts += "\u0000"; const m = /^[!#]?([A-Za-z_]\w*|\d+|[@*#?$!-])/.exec(inner); if (m) w.vars.push(m[1]); if (/^!/.test(inner)) w.indirect = true; return; }
    if (n === "'" && !w.inDouble) { // $'...'
      this.i += 2; let raw = "";
      for (;;) {
        if (this.eof()) throw new ShellParseError("unterminated $'...'");
        const c = this.s[this.i++];
        if (c === "\\") { raw += c + (this.s[this.i++] ?? ""); continue; }
        if (c === "'") break;
        raw += c;
      }
      w.parts += decodeAnsiC(raw); w.quoted = true; w.patternEsc += escapePattern(decodeAnsiC(raw)); return;
    }
    if (n === '"' && !w.inDouble) { this.i += 2; this.readDouble(w); return; }
    const m = /^([A-Za-z_]\w*|\d|[@*#?$!-])/.exec(this.s.slice(this.i + 1));
    if (m) { this.i += 1 + m[0].length; w.dynamic = true; w.parts += "\u0000"; w.vars.push(m[0]); return; }
    w.parts += "$"; w.patternEsc += "\\$"; this.i++;
  }

  readDouble(w) { // after opening "
    w.quoted = true; const prev = w.inDouble; w.inDouble = true;
    for (;;) {
      if (this.eof()) throw new ShellParseError('unterminated "');
      const c = this.s[this.i];
      if (c === '"') { this.i++; break; }
      if (c === "\\") {
        const n = this.s[this.i + 1];
        if (n === "\n") { this.i += 2; continue; }
        if (["$", "`", '"', "\\"].includes(n)) { w.parts += n; w.patternEsc += escapePattern(n); this.i += 2; continue; }
        w.parts += "\\"; w.patternEsc += "\\\\"; this.i++; continue;
      }
      if (c === "$") { this.readDollar(w); continue; }
      if (c === "`") { this.i++; const inner = this.readBacktick(); this.nested(inner); w.dynamic = true; w.cmdsub = true; w.parts += "\u0000"; w.subs.push(inner); continue; }
      w.parts += c; w.patternEsc += escapePattern(c); this.i++;
    }
    w.inDouble = prev;
  }

  readHeredocBodies() {
    for (const h of this.pendingHeredocs) {
      let body = "";
      for (;;) {
        if (this.eof()) break; // bash accepts EOF as terminator (with a warning)
        let e = this.s.indexOf("\n", this.i); if (e < 0) e = this.s.length;
        let line = this.s.slice(this.i, e);
        this.i = Math.min(e + 1, this.s.length);
        const cmp = h.strip ? line.replace(/^\t+/, "") : line;
        if (cmp === h.delim) break;
        body += (h.strip ? cmp : line) + "\n";
      }
      h.redir.body = body;
      if (!h.quoted) { // expansions run in the body: collect nested commands, mark dynamic
        const w = newWord();
        const sub = new Lexer(body, this.depth, this.sink);
        while (!sub.eof()) {
          const c = sub.s[sub.i];
          if (c === "\\" && ["$", "`", "\\", "\n"].includes(sub.s[sub.i + 1])) { sub.i += 2; continue; }
          if (c === "$") { sub.readDollar(w); continue; }
          if (c === "`") { sub.i++; const inner = sub.readBacktick(); sub.nested(inner); w.dynamic = true; continue; }
          sub.i++;
        }
        h.redir.bodyDynamic = w.dynamic;
      }
    }
    this.pendingHeredocs = [];
  }

  // Returns {type:"word", word} | {type:"op", op} | null at end. stopMode: used by readParenBody.
  next(stopMode = false) {
    // skip blanks and comments
    for (;;) {
      if (this.eof()) return null;
      const c = this.s[this.i];
      if (c === " " || c === "\t" || c === "\r") { this.i++; continue; }
      if (c === "\\" && this.s[this.i + 1] === "\n") { this.i += 2; continue; }
      if (c === "#") { while (!this.eof() && this.s[this.i] !== "\n") this.i++; continue; }
      break;
    }
    const c = this.s[this.i];
    // process substitution
    if ((c === "<" || c === ">") && this.s[this.i + 1] === "(") {
      this.i += 2; const inner = this.readParenBody();
      if (!stopMode) this.nested(inner);
      const w = newWord(); w.dynamic = true; w.parts = "/dev/fd/\u0000"; w.procsub = true; w.subs.push(inner);
      return { type: "word", word: finishWord(w) };
    }
    for (const op of OPS) {
      if (this.s.startsWith(op, this.i)) {
        this.i += op.length;
        if (op === "\n" && this.pendingHeredocs.length && !stopMode) this.readHeredocBodies();
        else if (op === "\n" && this.pendingHeredocs.length && stopMode) this.readHeredocBodies();
        return { type: "op", op };
      }
    }
    // word
    const w = newWord();
    const startI = this.i;
    while (!this.eof()) {
      const ch = this.s[this.i];
      if (" \t\r\n;&|<>()".includes(ch)) {
        // array assignment name=( ... )
        if (ch === "(" && /^[A-Za-z_]\w*\+?=$/.test(w.parts) && !w.quoted) {
          this.i++; const inner = this.readParenBody(); if (!stopMode) this.nested("true " + inner);
          w.parts += "(\u0000)"; w.dynamic = true; continue;
        }
        // extglob like @(a|b) / !(x): treat as dynamic text
        if (ch === "(" && /[?*+@!]$/.test(w.parts) && this.i > startI) {
          this.i++; let d = 1; while (!this.eof() && d) { if (this.s[this.i] === "(") d++; else if (this.s[this.i] === ")") d--; this.i++; }
          w.parts += "(\u0000)"; w.dynamic = true; w.glob = true; continue;
        }
        break;
      }
      if (ch === "\\") {
        const n = this.s[this.i + 1];
        if (n === "\n") { this.i += 2; continue; }
        if (n === undefined) { this.i++; continue; }
        w.parts += n; w.patternEsc += escapePattern(n); w.quoted = true; this.i += 2; continue;
      }
      if (ch === "'") {
        const e = this.s.indexOf("'", this.i + 1);
        if (e < 0) throw new ShellParseError("unterminated ' quote");
        const lit = this.s.slice(this.i + 1, e);
        w.parts += lit; w.patternEsc += escapePattern(lit); w.quoted = true; this.i = e + 1; continue;
      }
      if (ch === '"') { this.i++; this.readDouble(w); continue; }
      if (ch === "$") { this.readDollar(w); continue; }
      if (ch === "`") { this.i++; const inner = this.readBacktick(); if (!stopMode) this.nested(inner); w.dynamic = true; w.cmdsub = true; w.parts += "\u0000"; w.subs.push(inner); continue; }
      if (ch === "~" && this.i === startI) w.tilde = true;
      if ("*?[".includes(ch)) w.glob = true;
      if (ch === "{" || ch === "}") w.brace = true;
      w.parts += ch; w.patternEsc += ch; this.i++;
    }
    // fd number before a redirection: 2> 2>&1 {fd}>
    const nc = this.s[this.i];
    if ((nc === "<" || nc === ">") && !w.quoted && !w.dynamic && (/^\d+$/.test(w.parts) || /^\{[A-Za-z_]\w*\}$/.test(w.parts))) {
      return { type: "fd", fd: w.parts };
    }
    return { type: "word", word: finishWord(w) };
  }
}

function escapePattern(s) { return s.replace(/[\\*?[\]{}~]/g, (m) => "\\" + m); }
function newWord() { return { parts: "", patternEsc: "", dynamic: false, quoted: false, glob: false, brace: false, tilde: false, subs: [], vars: [], cmdsub: false }; }
function finishWord(w) {
  return {
    text: w.parts,               // literal value; \u0000 marks where a run-time expansion goes
    pattern: w.patternEsc,       // unquoted glob/brace characters raw, quoted ones backslash-escaped
    dynamic: w.dynamic, quoted: w.quoted, glob: w.glob && !w.dynamic, brace: w.brace && !w.dynamic,
    tilde: w.tilde, subs: w.subs, vars: w.vars, cmdsub: w.cmdsub, procsub: !!w.procsub, indirect: !!w.indirect,
  };
}

// Parse into a flat list of simple commands: { argv: Word[], assigns: [{name, value: Word}], redirs: [{op, fd, target: Word|null, body, bodyDynamic, quotedDelim}], stdinPipe: bool, kind? }
function parseInternal(src, depth) {
  const out = [];
  const lx = new Lexer(src, depth, out);
  let cur = null; let prevSep = null;
  let mode = "cmd"; // cmd | for-header | case-word | case-pattern | arith | dbracket
  let caseDepth = 0;
  const flush = (sep) => {
    if (cur && (cur.argv.length || cur.assigns.length || cur.redirs.length)) out.push(cur);
    cur = null; prevSep = sep;
  };
  const start = () => { if (!cur) cur = { argv: [], assigns: [], redirs: [], stdinPipe: prevSep === "|" || prevSep === "|&" }; return cur; };
  for (;;) {
    const t = lx.next();
    if (t === null) break;
    if (mode === "arith") { if (t.type === "op" && t.op === ")") { const t2 = lx.next(); if (t2 && t2.type === "op" && t2.op === ")") { mode = "cmd"; } } continue; }
    if (mode === "dbracket") { if (t.type === "word" && t.word.text === "]]") mode = "cmd"; continue; }
    if (mode === "for-header") { if (t.type === "op" && (t.op === ";" || t.op === "\n")) { mode = "cmd"; prevSep = t.op; } else if (t.type === "word" && t.word.text === "do" && !t.word.quoted) mode = "cmd"; continue; }
    if (mode === "case-word") { if (t.type === "word" && t.word.text === "in" && !t.word.quoted) mode = "case-pattern"; continue; }
    if (mode === "case-pattern") {
      if (t.type === "word" && t.word.text === "esac" && !t.word.quoted) { caseDepth--; mode = "cmd"; continue; }
      if (t.type === "op" && t.op === ")") { mode = "cmd"; prevSep = ";"; }
      continue;
    }
    if (t.type === "fd") { const t2 = lx.next(); if (!t2 || t2.type !== "op" || !REDIRS.has(t2.op)) throw new ShellParseError("bad redirection"); handleRedir(t2.op, t.fd); continue; }
    if (t.type === "op") {
      if (REDIRS.has(t.op)) { handleRedir(t.op, null); continue; }
      if (t.op === "((" && !cur) { mode = "arith"; continue; }
      if (t.op === "(" && cur && cur.argv.length === 1 && !cur.assigns.length) { // name () { body }  function definition
        const t2 = lx.next(); if (!t2 || t2.type !== "op" || t2.op !== ")") throw new ShellParseError("unsupported syntax near (");
        cur = null; prevSep = ";"; continue;
      }
      if ((t.op === ";;" || t.op === ";&" || t.op === ";;&") && caseDepth > 0) { flush(";"); mode = "case-pattern"; continue; }
      flush(t.op); continue;
    }
    // word
    const w = t.word;
    if (!cur || (!cur.argv.length)) {
      if (!w.quoted && !w.dynamic) {
        if (!cur || !cur.assigns.length) {
          if (RESERVED_PREFIX.has(w.text)) { prevSep = prevSep === "|" ? "|" : ";"; continue; }
          if (w.text === "for" || w.text === "select") { mode = "for-header"; continue; }
          if (w.text === "case") { mode = "case-word"; caseDepth++; continue; }
          if (w.text === "[[") { mode = "dbracket"; continue; }
          if (w.text === "function") { const t2 = lx.next(); if (!t2 || t2.type !== "word") throw new ShellParseError("bad function definition"); const t3 = lx.next(); if (t3 && t3.type === "op" && t3.op === "(") { const t4 = lx.next(); if (!t4 || t4.op !== ")") throw new ShellParseError("bad function definition"); } else if (t3 && t3.type === "word" && t3.word.text === "{") { /* body follows */ } else if (t3) { throw new ShellParseError("bad function definition"); } prevSep = ";"; continue; }
          if (w.text === "}" || w.text === "{") continue;
        }
        const am = /^([A-Za-z_]\w*)(\[[^\]]*\])?\+?=/.exec(w.text);
        if (am) { start().assigns.push({ name: am[1], value: { ...w, text: w.text.slice(am[0].length), pattern: w.pattern.slice(am[0].length) } }); continue; }
      } else if (w.dynamic || w.quoted) {
        const am = /^([A-Za-z_]\w*)(\[[^\]]*\])?\+?=/.exec(w.text);
        if (am && /^([A-Za-z_]\w*)(\[[^\]]*\])?\+?=/.test(w.pattern)) { start().assigns.push({ name: am[1], value: { ...w, text: w.text.slice(am[0].length) } }); continue; }
      }
    }
    start().argv.push(w);
  }
  if (lx.pendingHeredocs.length) lx.readHeredocBodies();
  flush(null);
  if (mode === "arith" || mode === "dbracket") throw new ShellParseError("unterminated (( or [[");
  return out;

  function handleRedir(op, fd) {
    const c = start();
    const t2 = lx.next();
    if (!t2 || t2.type !== "word") throw new ShellParseError(`missing target after ${op}`);
    const r = { op, fd, target: t2.word, body: null, bodyDynamic: false, quotedDelim: false };
    if (op === "<<" || op === "<<-") {
      r.quotedDelim = t2.word.quoted; r.target = null;
      lx.pendingHeredocs.push({ delim: t2.word.text, strip: op === "<<-", quoted: t2.word.quoted, redir: r });
    }
    if (op === "<<<") { r.body = t2.word.text; r.bodyDynamic = t2.word.dynamic; r.target = null; }
    c.redirs.push(r);
  }
}

export function parse(src) {
  return parseInternal(String(src), 0);
}

// Brace expansion of a pattern string (quoted chars are backslash-escaped). Bounded.
export function braceExpand(p, limit = 256) {
  const find = (s) => {
    let depth = 0, start = -1, commas = [];
    for (let i = 0; i < s.length; i++) {
      const c = s[i];
      if (c === "\\") { i++; continue; }
      if (c === "{") { if (depth === 0) { start = i; commas = []; } depth++; }
      else if (c === "," && depth === 1) commas.push(i);
      else if (c === "}" && depth > 0) { depth--; if (depth === 0) { if (commas.length) return { start, end: i, commas }; const seq = /^\{(-?\d+|[a-zA-Z])\.\.(-?\d+|[a-zA-Z])\}/.exec(s.slice(start)); if (seq) return { start, end: i, seq }; start = -1; } }
    }
    return null;
  };
  const out = []; const stack = [p];
  while (stack.length && out.length < limit) {
    const s = stack.pop(); const f = find(s);
    if (!f) { out.push(s); continue; }
    const pre = s.slice(0, f.start), post = s.slice(f.end + 1);
    let alts;
    if (f.seq) {
      const [a, b] = [f.seq[1], f.seq[2]]; alts = [];
      if (/^-?\d+$/.test(a) && /^-?\d+$/.test(b)) { const x = +a, y = +b; const st = x <= y ? 1 : -1; for (let k = x; st > 0 ? k <= y : k >= y; k += st) { alts.push(String(k)); if (alts.length > limit) break; } }
      else { const x = a.charCodeAt(0), y = b.charCodeAt(0); const st = x <= y ? 1 : -1; for (let k = x; st > 0 ? k <= y : k >= y; k += st) alts.push(String.fromCharCode(k)); }
    } else {
      alts = []; let last = f.start + 1;
      for (const c of [...f.commas, f.end]) { alts.push(s.slice(last, c)); last = c + 1; }
    }
    for (const a of alts.reverse()) stack.push(pre + a + post);
  }
  return out;
}

export function unescapePattern(p) { return p.replace(/\\(.)/g, "$1"); }
