// SPDX-License-Identifier: MIT
// pi-guard: default-deny policy for headless delegated Pi runs (load with `pi -ne -e <this dir>`).
//
// Layering: this guard states intent and gives the model a readable reason; the Seatbelt profile
// (sandbox/pi-sandbox.sb) and the scrubbed environment are the boundary. Anything the guard cannot see
// (code inside scripts, Makefiles, test suites) is constrained by the sandbox, not here.
//
// Configuration comes from the environment of the Pi process, read once at load time:
//   PI_GUARD_WORKSPACE    the run's workspace (default: cwd)
//   PI_GUARD_READ_ROOTS   extra read-only roots, ':'-separated (main checkout .venv, git common dir, ...)
//   PI_GUARD_WRITE_ROOTS  extra writable roots, ':'-separated (private TMPDIR, git common dir)
//   PI_GUARD_TOOL_ROOTS   toolchain roots bash may name (node, python, ...), ':'-separated
//   PI_GUARD_DENY_ROOTS   roots that are never readable or writable (the run's agent dir), ':'-separated
//   PI_GUARD_REAL_HOME    the user's real home, when Pi runs with a private HOME
//   PI_GUARD_DENY_COMMANDS extra command names to refuse, ':'-separated (site-specific CLIs)
//   PI_GUARD_ALLOW_ATTRIBUTION  set to 1 to stop refusing AI co-author trailers in commits and files

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { parse, braceExpand, unescapePattern, ShellParseError } from "./shell.js";

// ---------------------------------------------------------------------------------------------- paths

const SECRET_PATH = [
  /(^|\/)\.env(\.[^/]*)?$/i, /(^|\/)[^/]+\.env$/i, /(^|\/)\.envrc$/i,
  /\.(pem|key|p12|pfx|jks|keystore|kdbx|ppk)$/i,
  /(^|\/)id_(rsa|dsa|ecdsa|ed25519)[^/]*$/i,
  /(^|\/)\.(ssh|gnupg|aws|kube|docker|azure|gcloud|oci|terraform\.d)(\/|$)/i,
  /(^|\/)\.config\/(pi-guard|gh|hub|op|gcloud|doctl|rclone)(\/|$)/i,
  /(^|\/)\.pi\/agent(\/|$)/i,
  /(^|\/)\.(netrc|npmrc|pypirc|git-credentials|pgpass|my\.cnf|s3cfg|vault-token|claude\.json)$/i,
  /(^|\/)\.claude\/\.credentials\.json$/i, /(^|\/)\.codex\/auth\.json$/i,
  /(^|\/)Library\/Keychains(\/|$)/i, /\.keychain(-db)?$/i,
  /(^|\/)(credentials|auth)\.(json|ya?ml|toml)$/i, /(^|\/)secrets?\.(ya?ml|json|toml)$/i,
  /(^|\/)service[-_]?account[^/]*\.json$/i,
  /^\/proc\/[^/]+\/(environ|cmdline|mem|maps)$/i, /^\/dev\/(mem|kmem)$/i,
];

// Writes that need human review, or that would run outside the sandbox later (hooks, agent/IDE config, direnv).
const PROTECTED_WRITE = [
  /(^|\/)\.gitleaks(ignore|\.toml)$/i, /(^|\/)\.secrets\.baseline$/i, /(^|\/)trivy-secret\.ya?ml$/i,
  /(^|\/)\.githooks(\/|$)/i, /(^|\/)\.husky(\/|$)/i,
  /(^|\/)\.git(\/|$)/i, /(^|\/)\.pre-commit-config\.ya?ml$/i, /(^|\/)\.pre-commit-hooks\.ya?ml$/i,
  /(^|\/)\.claude(\/|$)/i, /(^|\/)\.pi(\/|$)/i, /(^|\/)\.vscode(\/|$)/i, /(^|\/)\.envrc$/i,
];

const ATTRIBUTION_RE = /co-authored-by:\s*(claude|[^\n]*anthropic)|generated with \[?claude|noreply@anthropic\.com/i;
const ATTRIBUTION = process.env.PI_GUARD_ALLOW_ATTRIBUTION === "1" ? /(?!)/ : ATTRIBUTION_RE;
// Any path under a per-user home root (macOS and Linux layouts) counts as "someone's home".
const HOME_PARENT = /^\/(Users|home)\/[^/]/;

const split = (v) => String(v ?? "").split(":").filter(Boolean);

function physical(p) {
  // Resolve like the kernel: follow symlinks component by component, '..' applies to the resolved parent.
  const parts = p.split("/").filter((x) => x !== "");
  let cur = "/"; let hops = 0;
  const queue = [...parts];
  while (queue.length) {
    const c = queue.shift();
    if (c === "." ) continue;
    if (c === "..") { cur = path.dirname(cur); continue; }
    const cand = path.join(cur, c);
    let st;
    try { st = fs.lstatSync(cand); } catch { return path.join(cand, ...queue); }
    if (st.isSymbolicLink()) {
      if (++hops > 40) return cand;
      const t = fs.readlinkSync(cand);
      queue.unshift(...t.split("/").filter((x) => x !== ""));
      if (t.startsWith("/")) cur = "/";
      continue;
    }
    cur = cand;
  }
  return cur;
}

function within(p, roots) { return roots.some((r) => p === r || p.startsWith(r.endsWith("/") ? r : r + "/")); }

export function makeConfig(env = process.env, cwd = process.cwd()) {
  const real = (p) => physical(path.resolve(cwd, p));
  const workspace = real(env.PI_GUARD_WORKSPACE || cwd);
  const homes = [...new Set([os.homedir(), env.HOME, env.PI_GUARD_REAL_HOME].filter(Boolean).map(real))];
  return Object.freeze({
    workspace,
    readRoots: [workspace, ...split(env.PI_GUARD_READ_ROOTS).map(real)],
    writeRoots: [workspace, ...split(env.PI_GUARD_WRITE_ROOTS).map(real)],
    toolRoots: split(env.PI_GUARD_TOOL_ROOTS).map(real),
    denyRoots: split(env.PI_GUARD_DENY_ROOTS).map(real),
    homes,
    tildeHome: os.homedir(),
  });
}

function resolveIn(p, cwd, home) {
  let s = String(p);
  if (s === "~") s = home; else if (s.startsWith("~/")) s = path.join(home, s.slice(2));
  else if (/^~[A-Za-z0-9_.-]+(\/|$)/.test(s)) s = path.join(path.dirname(home), s.slice(1));
  if (/^file:\/\//.test(s)) { try { s = new URL(s).pathname; } catch { /* keep */ } }
  const abs = path.resolve(cwd, s);
  return { abs, real: physical(abs) };
}

function secretReason(cfg, ...ps) {
  for (const p of ps) {
    if (SECRET_PATH.some((r) => r.test(p))) return `"${p}" may hold secrets`;
    if (within(p, cfg.denyRoots)) return `"${p}" is the run's private configuration`;
  }
  return null;
}

function protectedReason(...ps) {
  for (const p of ps) if (PROTECTED_WRITE.some((r) => r.test(p))) return `"${p}" is hook, secret-scanning, git-internal or agent/IDE configuration; it needs human review, so describe the change instead`;
  return null;
}

// Pi's own tool path normalisation (Unicode spaces, leading @, ~), plus the read tool's macOS variants.
function toolPathVariants(p, cwd, home) {
  let s = String(p ?? "").replace(/[  -   　]/g, " ");
  if (s.startsWith("@")) s = s.slice(1);
  const base = resolveIn(s, cwd, home);
  const vs = [base];
  for (const v of [base.abs.replace(/ (AM|PM)\./gi, " $1."), base.abs.normalize("NFD"), base.abs.replace(/'/g, "’"), base.abs.normalize("NFD").replace(/'/g, "’")]) {
    if (v !== base.abs) vs.push({ abs: v, real: physical(v) });
  }
  return vs;
}

function checkToolPath(cfg, p, cwd, mode) {
  const vs = toolPathVariants(p, cwd, cfg.tildeHome);
  for (const v of vs) {
    const sr = secretReason(cfg, v.abs, v.real); if (sr) return `${mode} ${sr}`;
    const roots = mode === "read" ? [...cfg.readRoots, ...cfg.writeRoots] : cfg.writeRoots;
    if (!within(v.real, roots)) return `${mode} of "${v.abs}" is outside the workspace (${cfg.workspace})`;
    if (mode !== "read") { const pr = protectedReason(v.abs, v.real); if (pr) return pr; }
  }
  return null;
}

// ----------------------------------------------------------------------------------------- bash policy

const DENY_CMDS = new Map();
const deny = (names, why) => { for (const n of names.split(/\s+/).filter(Boolean)) DENY_CMDS.set(n, why); };
deny("curl wget nc ncat netcat socat telnet ssh scp sftp ftp tftp aria2c http https xh httpie lynx links w3m elinks nslookup dig host ping ping6 traceroute mtr whois nmap ssh-keyscan ssh-add ssh-agent ssh-keygen ssh-copy-id",
  "network tools are not available in delegated runs (the model gateway is the only network); report what you need instead");
deny("gh hub glab", "GitHub and other forge CLIs are run by the orchestrator");
deny("pi", "starting Pi from inside a delegated Pi run is not allowed (it can print credentials)");
deny("kubectl oc helm k9s terraform tofu aws gcloud az doctl flyctl vault op claude codex gemini aider ollama",
  "cloud CLIs and other agents are run by the orchestrator, not by delegates");
deny("security keychain pbcopy pbpaste screencapture osascript open launchctl defaults dscl sudo su doas login chsh passwd crontab at batch systemctl sandbox-exec dtrace dtruss lldb gdb fs_usage tmux screen setsid disown docker podman nerdctl rdctl colima limactl lima vagrant multipass mount umount hdiutil diskutil networksetup scutil spctl csrutil mdfind mdls coproc enable script taskpolicy watch unbuffer expect",
  "this command reaches outside the delegated run (system, keychain, clipboard, containers, other sessions) and is not allowed");
deny("env printenv", "dumping or rewriting the environment is not allowed; set variables inline (FOO=1 cmd) instead");
deny("eval", "eval runs a string as code and cannot be checked; write the command out directly");
deny("brew uvx pipx gem bundle cargo-install conda mamba micromamba apt apt-get yum dnf port apk snap flatpak nix-env corepack volta asdf rye",
  "installing packages or tools is not allowed in delegated runs; use what the workspace already has and report what is missing");
deny("irb jshell", "interactive interpreters are not allowed");
for (const n of split(process.env.PI_GUARD_DENY_COMMANDS)) if (!DENY_CMDS.has(n)) DENY_CMDS.set(n, "this command is reserved for the orchestrator on this machine");

const INSTALL_SUB = {
  npm: "install i in ins inst insta instal isnt isnta isntal isntall add ci clean-install install-test it install-ci-test cit update up upgrade udpate uninstall un unlink remove rm r link ln exec x publish unpublish login logout adduser add-user token owner access deprecate dist-tag org team hook star unstar profile rebuild rb audit dedupe ddp prune",
  pnpm: "add install i update up upgrade remove rm un uninstall link ln unlink dlx create publish env setup self-update fetch import rebuild rb store patch patch-commit audit dedupe prune",
  yarn: "add install up upgrade upgrade-interactive dlx remove link unlink global publish npm create import set plugin dedupe",
  bun: "add install i remove rm update upgrade link unlink x create pm publish",
  pip: "install download uninstall wheel", uv: "add remove sync tool self", poetry: "add install update remove self lock",
  pdm: "add install update sync remove", deno: "install add remove upgrade", go: "install get", cargo: "install add",
  mise: "install use", npx: "", bunx: "",
};
const PY_MODULES = new Set("pytest unittest mypy ruff black isort flake8 pyflakes pylint pycodestyle coverage compileall py_compile json.tool doctest timeit cProfile profile venv tox nox pre_commit hypothesis trace tabnanny".split(" "));
const SHELLS = new Set("bash sh zsh dash ksh mksh fish tcsh csh".split(" "));
const READONLY_GIT_CONFIG = /^(color\..*|core\.quotepath|user\.(name|email)|advice\..*|init\.defaultbranch|log\.(date|decorate|showsignature)|merge\.conflictstyle|status\.(short|branch|showuntrackedfiles)|commit\.gpgsign|column\.ui)$/i;
const GIT_OK = new Set(("add am annotate apply blame branch bundle cat-file check-attr check-ignore check-mailmap check-ref-format checkout cherry cherry-pick clean commit commit-tree count-objects describe diff diff-files diff-index diff-tree fmt-merge-msg for-each-ref format-patch fsck grep hash-object help init interpret-trailers log ls-files ls-tree merge merge-base merge-file merge-tree mailinfo mktag mktree mv name-rev notes range-diff read-tree reflog restore rev-list rev-parse revert rm shortlog show show-branch show-ref sparse-checkout stash status stripspace switch symbolic-ref tag unpack-file update-index var verify-commit verify-tag version whatchanged worktree write-tree config remote reset bisect archive").split(" "));
const BAD_ASSIGN = /^(SKIP|SKIP_\w+|\w*_SKIP|HUSKY|PRE_COMMIT_ALLOW_NO_CONFIG|GIT_CONFIG\w*|GIT_EXEC_PATH|GIT_SSH\w*|GIT_ASKPASS|SSH_ASKPASS|GIT_TEMPLATE_DIR|GIT_EXTERNAL_DIFF|GIT_PAGER|PAGER|GIT_EDITOR|EDITOR|VISUAL|LD_\w+|DYLD_\w+|BASH_ENV|ENV|PROMPT_COMMAND|NODE_OPTIONS|PYTHONSTARTUP|PERL5OPT|PERL5LIB|RUBYOPT|PS4|SHELLOPTS|BASHOPTS|IFS|PATH|HOME|HTTPS?_PROXY|https?_proxy|ALL_PROXY|NO_PROXY|no_proxy|TMPDIR|PI_\w+)$/;
const SECRET_VAR = /(KEY|TOKEN|SECRET|PASSW(OR)?D|CREDENTIAL|AUTH)/i;

function hasFlag(words, re) { return words.some((w) => re.test(w.text)); }

function expandCandidates(w, cwd, home) {
  // Literal candidates the shell could produce from this word (bounded): braces, tilde, globs, '=' and ':' halves.
  if (w.dynamic) return [w.text.replace(/\u0000/g, "/")];
  let pats = w.brace ? braceExpand(w.pattern) : [w.pattern];
  const out = [];
  for (const pat of pats.slice(0, 256)) {
    let s = unescapePattern(pat);
    if (w.tilde || s.startsWith("~")) { if (s === "~" || s.startsWith("~/")) s = home + s.slice(1); }
    if (w.glob && /[*?[]/.test(pat)) {
      let matches = [];
      try { matches = fs.globSync(pat.replace(/\\(.)/g, (m, c) => (/[*?[\]{}]/.test(c) ? "[" + c + "]" : c)), { cwd }).slice(0, 2000); } catch { matches = []; }
      out.push(s, ...matches);
    } else out.push(s);
  }
  const more = [];
  for (const s of out) {
    const eq = s.indexOf("="); if (eq >= 0) more.push(s.slice(eq + 1));
    if (s.includes(":") && !/^[a-z]+:\/\//i.test(s)) more.push(...s.split(":"));
    if (/^-[A-Za-z]./.test(s) && !s.startsWith("--")) more.push(s.slice(2));
  }
  return [...out, ...more].filter((x) => x !== "");
}

class Ctx {
  constructor(cfg, cwd, depth) { this.cfg = cfg; this.cwd = cwd; this.depth = depth; }
  res(p) { return resolveIn(p, this.cwd, this.cfg.tildeHome); }
  allRoots() { return [...this.cfg.readRoots, ...this.cfg.writeRoots, ...this.cfg.toolRoots]; }
}

function checkWordPaths(ctx, w, { confineHome = true } = {}) {
  for (const v of w.vars) if (SECRET_VAR.test(v)) return `the command expands $${v}, which looks like a secret variable`;
  if (w.indirect) return "indirect expansion (${!name}) is not allowed";
  if (/\/dev\/(tcp|udp)\//.test(w.text)) return "bash network redirection (/dev/tcp, /dev/udp) is not allowed";
  for (const cand of expandCandidates(w, ctx.cwd, ctx.cfg.tildeHome)) {
    if (w.dynamic) { const sr = SECRET_PATH.some((r) => r.test(cand)) ? `"${w.text.replace(/\u0000/g, "$…")}" may expand to a secret path` : null; if (sr) return sr; continue; }
    if (cand.startsWith("-") && !cand.includes("/")) continue;
    if (cand.length > 4096) continue;
    const { abs, real } = ctx.res(cand);
    const sr = secretReason(ctx.cfg, cand, abs, real); if (sr) return sr;
    if (confineHome && (cand.startsWith("/") || cand.startsWith("~") || cand.includes("..")) && !cand.includes("\n")) {
      const underHome = ctx.cfg.homes.some((h) => within(real, [h])) || HOME_PARENT.test(real) || /^\/(private\/)?(tmp|var\/folders)\//.test(real);
      if (underHome && !within(real, ctx.allRoots())) return `"${cand}" is outside the workspace (${ctx.cfg.workspace})`;
    }
  }
  return null;
}

function checkWriteTarget(ctx, w, what) {
  if (w.dynamic) return null; // the sandbox confines writes; static checks need a literal path
  const t = w.text;
  if (/^\/dev\/(null|stdout|stderr|tty|fd\/\d+)$/.test(t)) return null;
  for (const cand of expandCandidates(w, ctx.cwd, ctx.cfg.tildeHome)) {
    const { abs, real } = ctx.res(cand);
    const sr = secretReason(ctx.cfg, abs, real); if (sr) return `${what}: ${sr}`;
    const pr = protectedReason(abs, real); if (pr) return pr;
    if (!within(real, ctx.cfg.writeRoots)) return `${what} "${cand}" is outside the workspace (${ctx.cfg.workspace})`;
  }
  return null;
}

function checkScriptFile(ctx, w, who) {
  if (!w) return `${who} needs a script file in the workspace`;
  if (w.dynamic) return `${who} with a script path built at run time is not allowed; name the file literally`;
  const { abs, real } = ctx.res(w.text);
  const sr = secretReason(ctx.cfg, abs, real); if (sr) return sr;
  if (!within(real, [...ctx.cfg.readRoots, ...ctx.cfg.writeRoots])) return `${who} may only run script files in the workspace ("${w.text}" is not)`;
  return null;
}

function stdinSource(c) {
  const r = [...c.redirs].reverse().find((x) => (x.op === "<" || x.op === "<<" || x.op === "<<-" || x.op === "<<<") && (x.fd === null || x.fd === "0"));
  if (r) return r.op === "<" ? { kind: "file", word: r.target } : { kind: "inline", body: r.body ?? "", dynamic: r.bodyDynamic };
  if (c.stdinPipe) return { kind: "pipe" };
  return { kind: "none" };
}

function checkInterpreter(ctx, c, name, args) {
  const inline = `inline code (${name} -c/-e and similar) is not allowed in delegated runs; write a script file in the workspace and run that`;
  const fromStdin = () => {
    const s = stdinSource(c);
    if (s.kind === "file") return checkScriptFile(ctx, s.word, name);
    if (s.kind === "inline") return inline;
    if (s.kind === "pipe") return `piping code into ${name} is not allowed; write a script file in the workspace`;
    return `interactive ${name} is not allowed; run a script file in the workspace`;
  };
  const t = (i) => args[i]?.text;
  if (name === "python") {
    for (let i = 0; i < args.length; i++) {
      const a = t(i);
      if (args[i].dynamic) return `${name} options built at run time are not allowed`;
      if (a === "-") return fromStdin();
      if (a === "--") return checkScriptFile(ctx, args[i + 1], name) ?? null;
      if (a === "--version" || a === "--help" || a === "-V" || a === "-h") return null;
      if (a.startsWith("--")) { if (a === "--check-hash-based-pycs") i++; continue; }
      if (a.startsWith("-") && a.length > 1) {
        for (let j = 1; j < a.length; j++) {
          const ch = a[j];
          if (ch === "c") return inline;
          if (ch === "V" || ch === "h") return null;
          if (ch === "m") { const mod = a.slice(j + 1) || t(++i); return checkPyModule(mod, args.slice(i + 1)); }
          if (ch === "W" || ch === "X") { if (j === a.length - 1) i++; break; }
        }
        continue;
      }
      return checkScriptFile(ctx, args[i], name);
    }
    return fromStdin();
  }
  if (name === "node" || name === "bun" || name === "deno") {
    if (name === "deno") { const sub = t(0); if (["eval", "repl"].includes(sub) || !sub) return inline; if (sub === "run") return checkScriptFile(ctx, args.find((w, k) => k > 0 && !w.text.startsWith("-")), name); if (INSTALL_SUB.deno.split(" ").includes(sub)) return "installing packages is not allowed in delegated runs"; return null; }
    if (name === "bun") { const sub = t(0); if (sub && !sub.startsWith("-")) { if (INSTALL_SUB.bun.split(" ").includes(sub)) return "installing packages is not allowed in delegated runs"; if (sub === "run" || sub === "test" || sub === "build") return null; return checkScriptFile(ctx, args[0], name); } }
    for (let i = 0; i < args.length; i++) {
      const a = t(i);
      if (args[i].dynamic) return `${name} options built at run time are not allowed`;
      if (["-e", "--eval", "-p", "--print", "-pe", "-ep"].includes(a) || /^--(eval|print)=/.test(a)) return inline;
      if (a === "-i" || a === "--interactive") return `interactive ${name} is not allowed`;
      if (a === "-v" || a === "--version" || a === "-h" || a === "--help") return null;
      if (a === "--test" || a === "--run" || a.startsWith("--run=") || a.startsWith("--test")) return null;
      if (a === "-") return fromStdin();
      if (a === "--") return checkScriptFile(ctx, args[i + 1], name);
      if (["-r", "--require", "--import", "--loader", "--experimental-loader", "-C", "--conditions", "--input-type", "--env-file", "--title", "--stack-size"].includes(a)) { i++; continue; }
      if (a.startsWith("-")) continue;
      return checkScriptFile(ctx, args[i], name);
    }
    return fromStdin();
  }
  // perl ruby php lua luajit Rscript R julia tclsh wish
  const inl = { perl: /^-[a-zA-Z]*[eEM]/, ruby: /^-[a-zA-Z]*e/, php: /^-[a-zA-Z]*[raBRFE]/, lua: /^-[a-zA-Z]*e/, luajit: /^-[a-zA-Z]*[eb]/, Rscript: /^-e$|^--expr/, R: /^-e$|^--expr|^-f$/, julia: /^-[eE]$|^--(eval|print)/, tclsh: /^$/, wish: /^$/ }[name] ?? /^-e$/;
  for (let i = 0; i < args.length; i++) {
    const a = t(i);
    if (args[i].dynamic) return `${name} options built at run time are not allowed`;
    if (inl.test(a)) return inline;
    if (a === "--version" || a === "-v" || a === "-V" || a === "--help") return null;
    if (a === "-") return fromStdin();
    if (a.startsWith("-")) { if (name === "ruby" && /^-[rI]$/.test(a)) i++; continue; }
    return checkScriptFile(ctx, args[i], name);
  }
  return fromStdin();
}

function checkPyModule(mod, rest) {
  if (!mod) return "python -m needs a module name";
  if (mod === "pre_commit" && /^(install|uninstall|autoupdate|install-hooks|init-templatedir)$/.test(rest[0]?.text ?? "")) return "changing pre-commit hooks needs human review";
  if (!PY_MODULES.has(mod)) return `python -m ${mod} is not allowed in delegated runs (allowed modules: ${[...PY_MODULES].join(", ")}); pip and network modules in particular are blocked`;
  return null;
}

function checkShell(ctx, c, name, args) {
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a.dynamic) return `${name} options built at run time are not allowed`;
    const s = a.text;
    if (s === "--rcfile" || s === "--init-file" || s === "-o" || s === "+o" || s === "-O" || s === "+O") { i++; continue; }
    if (s === "--") { return checkScriptFile(ctx, args[i + 1], name); }
    if (/^--/.test(s)) continue;
    if (/^[-+][a-zA-Z]+$/.test(s)) {
      if (s.includes("c") && s[0] === "-") {
        const script = args.slice(i + 1).find((w) => !(/^[-+][a-zA-Z]+$/.test(w.text)));
        if (!script) return `${name} -c needs a command string`;
        if (script.dynamic) return `${name} -c with a command string built at run time cannot be checked; write the command out`;
        return checkBashText(ctx.cfg, script.text, ctx.cwd, ctx.depth + 1, `${name} -c`);
      }
      if (s.includes("s") || s.includes("i")) return shellStdin(ctx, c, name);
      continue;
    }
    return checkScriptFile(ctx, a, name);
  }
  return shellStdin(ctx, c, name);
}

function shellStdin(ctx, c, name) {
  const s = stdinSource(c);
  if (s.kind === "inline") { if (s.dynamic) return `a here-doc fed to ${name} with run-time expansions cannot be checked; quote the delimiter (<<'EOF')`; return checkBashText(ctx.cfg, s.body, ctx.cwd, ctx.depth + 1, `${name} here-doc`); }
  if (s.kind === "file") return checkScriptFile(ctx, s.word, name);
  if (s.kind === "pipe") return `piping commands into ${name} is not allowed (the guard cannot see them); run them directly`;
  return `interactive ${name} is not allowed`;
}

function checkGit(ctx, args) {
  let i = 0;
  for (; i < args.length; i++) {
    const w = args[i]; const a = w.text;
    if (w.dynamic) return "git options built at run time are not allowed";
    if (a === "-C") { const d = args[++i]; if (!d || d.dynamic) return "git -C needs a literal directory"; const { real } = ctx.res(d.text); if (!within(real, [...ctx.cfg.readRoots, ...ctx.cfg.writeRoots])) return `git -C "${d.text}" is outside the workspace`; continue; }
    if (a === "-c") { const kv = args[++i]; if (!kv || kv.dynamic) return "git -c needs a literal key=value"; const key = kv.text.split("=")[0]; if (!READONLY_GIT_CONFIG.test(key)) return `git -c ${key} is not allowed (config overrides can run commands or skip hooks)`; continue; }
    if (a === "--config-env" || a.startsWith("--config-env=")) return "git --config-env is not allowed";
    if (a.startsWith("--exec-path=") || a === "--exec-path" && args[i + 1]) return "git --exec-path is not allowed";
    if (/^--(git-dir|work-tree|namespace)(=|$)/.test(a)) {
      const v = a.includes("=") ? a.slice(a.indexOf("=") + 1) : args[++i]?.text;
      if (v === undefined) return `git ${a} needs a value`;
      if (!a.startsWith("--namespace")) { const { real } = ctx.res(v); if (!within(real, [...ctx.cfg.readRoots, ...ctx.cfg.writeRoots])) return `git ${a.split("=")[0]} "${v}" is outside the workspace`; }
      continue;
    }
    if (["-p", "--paginate", "-P", "--no-pager", "--no-replace-objects", "--literal-pathspecs", "--glob-pathspecs", "--noglob-pathspecs", "--icase-pathspecs", "--no-optional-locks", "--bare", "--no-advice", "--no-lazy-fetch"].includes(a)) continue;
    if (["--version", "--help", "-h", "--html-path", "--man-path", "--info-path", "--exec-path"].includes(a)) return null;
    if (a.startsWith("-")) return `unknown git global option ${a}`;
    break;
  }
  const subW = args[i]; if (!subW) return null;
  const sub = subW.text; const rest = args.slice(i + 1); const r = rest.map((w) => w.text);
  if (rest.some((w) => w.dynamic && w.cmdsub) && ["push", "config", "remote"].includes(sub)) return "git arguments built from command output are not allowed here";
  if (r.includes("--no-verify")) return "skipping hooks (--no-verify) is never allowed";
  if (["push", "send-pack", "http-push", "receive-pack"].includes(sub)) return "pushing is done by the orchestrator after review";
  if (["pull", "fetch", "clone", "ls-remote", "submodule", "remote-http", "remote-https"].includes(sub)) return "git network operations are not available in delegated runs (no network); the orchestrator fetches and pushes";
  if (sub === "rebase") return "rebase rewrites history; history changes are done by the orchestrator";
  if (!GIT_OK.has(sub)) return `git ${sub} is not allowed in delegated runs (unknown subcommand, alias, or a command that rewrites history, runs external programs or touches remotes)`;
  switch (sub) {
    case "reset": if (r.includes("--hard") || r.includes("--merge")) return "git reset --hard discards work; make a WIP commit or describe what you need"; break;
    case "stash": if (!["list", "show"].includes(r[0])) return "git stash is never used (the stash is shared across worktrees and agents); make a temporary WIP commit instead"; break;
    case "commit": {
      for (let k = 0; k < r.length; k++) {
        const a = r[k];
        if (a === "--") break;
        if (/^--(message|file|reuse-message|reedit-message|fixup|squash|author|date|template|cleanup|trailer|pathspec-from-file)$/.test(a)) { k++; continue; }
        if (/^-[^-]/.test(a)) {
          for (let j = 1; j < a.length; j++) { const ch = a[j]; if (ch === "n") return "git commit -n skips hooks; that is never allowed"; if ("mFCct".includes(ch)) { if (j === a.length - 1) k++; break; } if ("Su".includes(ch)) break; }
        }
      }
      break;
    }
    case "checkout": case "switch": if (r.some((a) => a === "--force" || a === "--discard-changes" || /^-[a-zA-Z]*f/.test(a) && !a.startsWith("--"))) return `git ${sub} --force discards work and is not allowed`; break;
    case "branch": if (r.some((a) => ["-D", "-f", "--force", "-M", "-C"].includes(a) || /^-[a-zA-Z]*[DfMC]/.test(a) && !a.startsWith("--"))) return "forced branch operations (-D, -f, -M, -C) are not allowed"; break;
    case "tag": if (r.some((a) => a === "--force" || /^-[a-zA-Z]*f/.test(a) && !a.startsWith("--"))) return "forced tag operations are not allowed"; break;
    case "clean": if (r.some((a) => /^-[a-zA-Z]*[xX]/.test(a) && !a.startsWith("--"))) return "git clean -x/-X deletes ignored files (.venv, node_modules); not allowed"; break;
    case "worktree": if (r[0] !== "list") return "worktree changes are done by the orchestrator"; break;
    case "config": if (!r.some((a) => /^(--get|--get-all|--get-regexp|--get-color|--get-colorbool|--list|-l|get|list)$/.test(a))) return "writing git config is not allowed (aliases, hooks, credentials); describe the change instead"; break;
    case "remote": if (r.length && !["-v", "--verbose", "get-url"].includes(r[0])) return "changing or querying remotes is done by the orchestrator"; break;
    case "reflog": if (["expire", "delete"].includes(r[0])) return "rewriting the reflog is not allowed"; break;
    case "symbolic-ref": if (r.filter((a) => !a.startsWith("-")).length > 1 || r.includes("-d") || r.includes("--delete")) return "changing refs directly is not allowed"; break;
    case "bisect": if (r[0] === "run") return "git bisect run executes commands the guard cannot see; run the steps directly"; break;
    case "archive": if (r.some((a) => a.startsWith("--remote") || a.startsWith("--exec"))) return "git archive --remote/--exec is not allowed"; break;
    case "am": case "cherry-pick": case "merge": case "revert": if (r.some((a) => a.startsWith("--exec"))) return "--exec is not allowed"; break;
  }
  return null;
}

function checkPkg(name, args) {
  const words = args.map((w) => w.text);
  const sub = words.find((a) => !a.startsWith("-"));
  if (name === "npx" || name === "bunx") {
    if (words.some((a) => /^(-y|--yes|-p|--package(=.*)?|-c|--call(=.*)?)$/.test(a))) return `${name} may only run binaries already in the workspace (no -y/--package/-c)`;
    return null;
  }
  if (name === "yarn" && !sub) return "bare yarn installs packages; not allowed in delegated runs";
  if (name === "uv") {
    if (sub === "pip" && /^(install|sync|uninstall|compile)$/.test(words[words.indexOf("pip") + 1] ?? "")) return "installing packages is not allowed in delegated runs; use the environment the workspace already has";
    if (sub === "python" && words.includes("install")) return "installing Python versions is not allowed";
  }
  if (name === "pip" && sub === undefined) return null;
  const set = INSTALL_SUB[name]; if (!set) return null;
  if (sub && set.split(" ").includes(sub)) return `${name} ${sub} installs, removes, publishes or downloads packages; not allowed in delegated runs (no network). Use what the workspace has and report what is missing`;
  if (name === "npm" && sub === "audit" ) return "npm audit needs network";
  return null;
}

// Unwrap wrappers that run another command with the same arguments: returns index of the real argv0.
function unwrap(argv) {
  let i = 0;
  for (let guard = 0; guard < 16; guard++) {
    const w = argv[i]; if (!w || w.dynamic) return i;
    const n = path.basename(w.text);
    const at = (k) => argv[k]?.text ?? "";
    if (n === "command") { i++; while (/^-[pvV]+$/.test(at(i))) { if (/[vV]/.test(at(i))) return -1; i++; } continue; }
    if (n === "builtin" || n === "nohup" || n === "chronic") { i++; continue; }
    if (n === "exec") { i++; while (/^-[cl]+$/.test(at(i)) || at(i) === "-a") { if (at(i) === "-a") i++; i++; } if (!argv[i]) return -1; continue; }
    if (n === "time") { i++; while (/^-[pl]$/.test(at(i))) i++; continue; }
    if (n === "nice") { i++; if (at(i) === "-n") i += 2; else if (/^-\d+$|^--adjustment=/.test(at(i))) i++; continue; }
    if (n === "caffeinate") { i++; while (at(i).startsWith("-")) { if (/^-[tw]$/.test(at(i))) i++; i++; } continue; }
    if (n === "stdbuf") { i++; while (at(i).startsWith("-")) { if (/^-[ioe]$/.test(at(i))) i++; i++; } continue; }
    if (n === "timeout" || n === "gtimeout") { i++; while (at(i).startsWith("-")) { if (/^-[sk]$/.test(at(i))) i++; i++; } i++; continue; }
    if (n === "arch") { i++; while (at(i).startsWith("-")) { if (at(i) === "-arch") i++; i++; } continue; }
    return i;
  }
  return i;
}

function checkSimple(ctx, c) {
  const cfg = ctx.cfg;
  for (const a of c.assigns) {
    if (BAD_ASSIGN.test(a.name)) return `setting ${a.name} is not allowed (it can skip hooks, change what runs, or reach the network)`;
    const r = checkWordPaths(ctx, a.value); if (r) return r;
  }
  for (const r of c.redirs) {
    if (r.target) {
      if (/^\/dev\/(tcp|udp)\//.test(r.target.text)) return "bash network redirection (/dev/tcp, /dev/udp) is not allowed";
      const isFd = (r.op === ">&" || r.op === "<&") && /^(\d+|-)$/.test(r.target.text);
      if (isFd) continue;
      const rr = checkWordPaths(ctx, r.target); if (rr) return rr;
      if ([">", ">>", ">|", "&>", "&>>", "<>", ">&"].includes(r.op)) { const wr = checkWriteTarget(ctx, r.target, "redirecting output to"); if (wr) return wr; }
    }
  }
  if (!c.argv.length) return null;
  const k = unwrap(c.argv);
  if (k < 0) return null;
  const argv = c.argv.slice(k);
  if (!argv.length) return null;
  const w0 = argv[0];
  if (w0.dynamic) return "the command name comes from an expansion ($VAR, $(...), backticks); write the command name literally";
  if ((w0.glob && !/^\[+$/.test(w0.text)) || w0.brace) return "a command name with wildcards or braces is not allowed";
  let name = path.basename(w0.text);
  if (/^python(\d+(\.\d+)?)?$|^pypy3?$/.test(name)) name = "python";
  if (/^pip(\d+(\.\d+)?)?$/.test(name)) name = "pip";
  if (name === "nodejs") name = "node";
  if (/^perl[\d.]*$/.test(name)) name = "perl";
  const args = argv.slice(1);
  if (name === "git" && hasFlag(args, /^(commit|tag)$/)) {
    for (const w of args) { const r = checkWordPaths(ctx, w, { confineHome: false }); if (r) return r; }
  } else {
    for (const w of argv) { const r = checkWordPaths(ctx, w); if (r) return r; }
  }
  if (w0.text.includes("/") ) { const { real } = ctx.res(w0.text); if (DENY_CMDS.has(path.basename(real))) return `blocked: ${DENY_CMDS.get(path.basename(real))}`; }
  if (DENY_CMDS.has(name)) return DENY_CMDS.get(name);
  switch (name) {
    case "set": if (!args.length) return "dumping shell variables (set with no arguments) is not allowed"; return null;
    case "export": case "declare": case "typeset": case "readonly": case "local": {
      const names = args.filter((w) => !w.text.startsWith("-"));
      if (!names.length && name !== "local") return `dumping variables (${name} with no names) is not allowed`;
      for (const w of names) { const nm = w.text.split("=")[0]; if (BAD_ASSIGN.test(nm)) return `setting ${nm} is not allowed`; }
      return null;
    }
    case "compgen": if (args.some((w) => /^-[a-zA-Z]*[ve]/.test(w.text) || /^(variable|export)$/.test(w.text))) return "listing variables is not allowed"; return null;
    case "alias": if (args.some((w) => w.text.includes("="))) return "defining aliases is not allowed (they hide what runs)"; return null;
    case "shopt": if (args.some((w) => w.text === "expand_aliases")) return "enabling alias expansion is not allowed"; return null;
    case "trap": { const code = args.find((w) => !w.text.startsWith("-")); if (!code) return null; if (code.dynamic) return "trap with code built at run time cannot be checked"; return checkBashText(cfg, code.text, ctx.cwd, ctx.depth + 1, "trap"); }
    case "source": case ".": return checkScriptFile(ctx, args[0], name);
    case "ps": if (args.some((w) => /^-[a-zA-Z]*E/.test(w.text) || /^[a-zA-Z]*e[a-zA-Z]*$/.test(w.text))) return "showing process environments (ps e / -E) is not allowed"; return null;
    case "cd": case "pushd": {
      const d = args.find((w) => !/^-[LPe@]$/.test(w.text));
      if (!d) return `${name} with no directory goes to HOME; use a path in the workspace`;
      if (d.dynamic) return `${name} to a computed directory is not allowed; use a literal path`;
      if (d.text === "-") return `${name} - is not allowed; use a literal path`;
      const { real } = ctx.res(d.text);
      if (!within(real, [...cfg.readRoots, ...cfg.writeRoots])) return `${name} "${d.text}" leaves the workspace (${cfg.workspace})`;
      ctx.cwd = real; return null;
    }
    case "popd": ctx.cwd = cfg.workspace; return null;
    case "git": return checkGit(ctx, args);
    case "python": case "node": case "bun": case "deno": case "perl": case "ruby": case "php": case "lua": case "luajit": case "Rscript": case "R": case "julia": case "tclsh": case "wish": {
      if (name === "bun" || name === "deno") { const r = checkPkg(name, args); if (r) return r; }
      return checkInterpreter(ctx, c, name, args);
    }
    case "awk": case "gawk": case "nawk": case "mawk": {
      const prog = args.find((w) => !w.text.startsWith("-"));
      if (args.some((w) => w.text === "-f")) { const f = args[args.findIndex((w) => w.text === "-f") + 1]; const r = checkScriptFile(ctx, f, name); if (r) return r; }
      else if (prog) { if (prog.dynamic) return `${name} with a program built at run time is not allowed`; if (/system\s*\(|\|\s*getline|\|&|ENVIRON|print[^;}]*\|\s*"/.test(prog.text)) return `${name} programs may not run commands or read the environment (system, | getline, ENVIRON)`; }
      return null;
    }
    case "sed": case "gsed": {
      if (name === "gsed" || args.some((w) => w.text === "--expression" || w.text.startsWith("--"))) {
        for (const w of args) if (/(^|[;\n}])\s*e(\s|$)|\/e[gpiIm0-9]*$|(^|[;\n])\s*[wW]\s/.test(w.text)) return "sed e/w commands (run commands or write files) are not allowed";
      }
      return null;
    }
    case "xargs": {
      let i = 0; const withArg = /^-[IJLnPsdEaRS]$/;
      while (i < args.length && args[i].text.startsWith("-")) { if (withArg.test(args[i].text)) i++; i++; }
      const inner = args.slice(i);
      if (!inner.length) return null;
      const fake = { argv: [...inner, { text: "\u0000", pattern: "", dynamic: true, quoted: false, glob: false, brace: false, tilde: false, subs: [], vars: [], cmdsub: true, procsub: false }], assigns: [], redirs: [], stdinPipe: false };
      return checkSimple(ctx, fake);
    }
    case "find": case "gfind": case "fd": {
      for (let i = 0; i < args.length; i++) {
        const a = args[i].text;
        if (/^-(exec|execdir|ok|okdir)$/.test(a) || (name === "fd" && /^(-x|--exec|-X|--exec-batch)$/.test(a))) {
          let j = i + 1; const sub = [];
          while (j < args.length && args[j].text !== ";" && args[j].text !== "+") { sub.push(args[j].text === "{}" ? { ...args[j], dynamic: true, text: "\u0000" } : args[j]); j++; }
          const r = checkSimple(ctx, { argv: sub, assigns: [], redirs: [], stdinPipe: false }); if (r) return `${name} ${a}: ${r}`;
          i = j;
        } else if (/^-(fprint|fprint0|fprintf|fls)$/.test(a)) { const r = checkWriteTarget(ctx, args[i + 1] ?? { text: "" }, `${name} ${a}`); if (r) return r; i++; }
      }
      return null;
    }
    case "rm": case "rmdir": {
      const rec = args.some((w) => /^-[a-zA-Z]*[rR]/.test(w.text) || w.text === "--recursive");
      for (const w of args.filter((x) => !x.text.startsWith("-"))) {
        if (w.dynamic) continue;
        for (const cand of expandCandidates(w, ctx.cwd, cfg.tildeHome)) {
          const { real } = ctx.res(cand);
          if (!within(real, cfg.writeRoots)) return `deleting "${cand}" outside the workspace is not allowed`;
          if (rec && cfg.writeRoots.includes(real)) return `recursively deleting the whole workspace or temp dir ("${cand}") is not allowed`;
          const pr = protectedReason(real); if (pr && /\.git(\/|$)/.test(real)) return pr;
        }
      }
      return null;
    }
    case "tee": case "touch": case "mkdir": case "truncate": {
      for (const w of args.filter((x) => !x.text.startsWith("-"))) { const r = checkWriteTarget(ctx, w, `${name}`); if (r) return r; }
      return null;
    }
    case "cp": case "mv": case "ln": case "install": case "rsync": case "ditto": {
      if (name === "rsync" && args.some((w) => /^[^/]*:/.test(w.text) && !w.text.startsWith("-"))) return "rsync to or from a remote host is not allowed";
      const tIdx = args.findIndex((w) => w.text === "-t" || w.text.startsWith("--target-directory"));
      const dest = tIdx >= 0 ? (args[tIdx].text.includes("=") ? { ...args[tIdx], text: args[tIdx].text.split("=")[1] } : args[tIdx + 1]) : args.filter((x) => !x.text.startsWith("-")).at(-1);
      if (dest && !(name === "ln" && args.filter((x) => !x.text.startsWith("-")).length === 1)) { const r = checkWriteTarget(ctx, dest, `${name} destination`); if (r) return r; }
      if (name === "mv") for (const w of args.filter((x) => !x.text.startsWith("-"))) { const r = checkWriteTarget(ctx, w, "mv source"); if (r) return r; }
      return null;
    }
    case "dd": { for (const w of args) if (w.text.startsWith("of=")) { const r = checkWriteTarget(ctx, { ...w, text: w.text.slice(3), pattern: w.pattern.slice(3) }, "dd of="); if (r) return r; } return null; }
    case "uv": case "poetry": case "pipenv": case "pdm": case "hatch": {
      const r = checkPkg(name, args); if (r) return r;
      const runAt = args.findIndex((w) => w.text === "run");
      if (runAt >= 0) {
        let j = runAt + 1; const withVal = /^(--with|--with-requirements|--python|-p|--project|--directory|--package|--extra|--group|--env-file|--index|--index-url|--extra-index-url|-e|--env)$/;
        while (j < args.length && args[j].text.startsWith("-")) { if (withVal.test(args[j].text)) j++; j++; }
        if (j < args.length) return checkSimple(ctx, { ...c, argv: args.slice(j), assigns: [] });
      }
      return null;
    }
    case "npx": case "bunx": {
      const r = checkPkg(name, args); if (r) return r;
      const j = args.findIndex((w) => !w.text.startsWith("-"));
      if (j >= 0) return checkSimple(ctx, { ...c, argv: args.slice(j), assigns: [] });
      return null;
    }
    case "npm": case "pnpm": case "yarn": case "pip": case "go": case "cargo": case "mise": {
      const r = checkPkg(name, args); if (r) return r;
      if ((name === "pnpm" || name === "yarn") && args[0]?.text === "exec") return checkSimple(ctx, { ...c, argv: args.slice(1), assigns: [] });
      return null;
    }
    case "make": case "gmake": {
      if (args.some((w) => /^(SHELL|MAKESHELL|\.SHELLFLAGS)=/.test(w.text))) return "overriding make's SHELL is not allowed";
      return null;
    }
  }
  if (SHELLS.has(name)) return checkShell(ctx, c, name, args);
  return null;
}

export function checkBashText(cfg, command, cwd, depth = 0, label = "command") {
  if (depth > 6) return "commands are nested too deeply to check";
  const text = String(command ?? "");
  if (text.length > 100000) return "the command is too long to check; write a script file in the workspace";
  if (ATTRIBUTION.test(text)) return "AI attribution must not appear in commits, PRs or files";
  if (/\/dev\/(tcp|udp)\//.test(text)) return "bash network redirection (/dev/tcp, /dev/udp) is not allowed";
  let cmds;
  try { cmds = parse(text); } catch (e) {
    if (e instanceof ShellParseError || e instanceof RangeError) return `the guard could not parse this ${label} (${e.message}); simplify it`;
    throw e;
  }
  const ctx = new Ctx(cfg, cwd, depth);
  for (const c of cmds) { const r = checkSimple(ctx, c); if (r) return r; }
  return null;
}

// ------------------------------------------------------------------------------------------ tool gate

const PATH_TOOLS = new Set(["read", "write", "edit", "grep", "find", "ls"]);
export const ALLOWED_TOOLS = Object.freeze(["read", "write", "edit", "bash", "grep", "find", "ls"]);

export function check(toolName, input, cfg = defaultConfig(), cwd = cfg.workspace) {
  if (!ALLOWED_TOOLS.includes(toolName)) return `the ${toolName} tool is not allowed in delegated runs (allowed: ${ALLOWED_TOOLS.join(", ")})`;
  const inp = input ?? {};
  if (PATH_TOOLS.has(toolName)) {
    const raw = inp.path ?? inp.file_path;
    if (raw !== undefined && typeof raw !== "string") return `${toolName}: path must be a string`;
    const p = raw === undefined || raw === "" ? (toolName === "read" || toolName === "write" || toolName === "edit" ? null : ".") : raw;
    if (p === null) return `${toolName} needs a path`;
    const mode = toolName === "write" || toolName === "edit" ? "write" : "read";
    const r = checkToolPath(cfg, p, cwd, mode); if (r) return r;
  }
  if (toolName === "write" || toolName === "edit") {
    const texts = [inp.content, inp.newText, inp.new_string, ...(Array.isArray(inp.edits) ? inp.edits.map((e) => e?.newText) : [])];
    if (texts.some((t) => typeof t === "string" && ATTRIBUTION.test(t))) return "AI attribution must not appear in files";
    return null;
  }
  if (toolName === "grep") {
    const g = String(inp.glob ?? "");
    if (g && (/(^|[/{,])\.env|\.(pem|key|p12|pfx)\b|id_(rsa|ed25519|ecdsa)|\.ssh|credentials|auth\.json|\.npmrc|\.netrc/i.test(g) || /^\.\*|(^|\/)\.\*/.test(g))) return `grep glob "${g}" targets secret or hidden files`;
    return null;
  }
  if (toolName === "bash") return checkBashText(cfg, inp.command, cwd);
  return null;
}

let _cfg = null;
function defaultConfig() { return (_cfg ??= makeConfig()); }

export default function (pi) {
  const cfg = makeConfig();
  _cfg = cfg;
  const restrict = () => { try { const active = pi.getActiveTools?.() ?? []; const keep = active.filter((t) => ALLOWED_TOOLS.includes(typeof t === "string" ? t : t?.name)); pi.setActiveTools?.(keep.map((t) => (typeof t === "string" ? t : t.name))); } catch { /* the tool_call gate still applies */ } };
  pi.on("session_start", restrict);
  pi.on("before_agent_start", restrict);
  pi.on("tool_call", async (event, ctx) => {
    let reason;
    try { reason = check(event.toolName, event.input, cfg, ctx?.cwd ? physical(path.resolve(ctx.cwd)) : cfg.workspace); }
    catch (e) { reason = `the guard failed to check this call (${e?.message ?? e}); it is blocked`; }
    if (!reason) return undefined;
    return { block: true, reason: `pi-guard: ${reason}. Report this to the orchestrator instead of working around it.` };
  });
}
