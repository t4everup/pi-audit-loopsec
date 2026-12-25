/**
 * pi-audit-loopsec — extensions/loop-sec/settings.ts
 *
 * Project-level settings, at `<project>/.pi-loopsec/settings.json`.
 *
 * -----------------------------------------------------------------------
 * Scope of the command-probe setting
 * -----------------------------------------------------------------------
 *
 * allowCommandProbes controls only the extension's recorded sec_verify command
 * probe. It is on by default. It does not restrict Pi's bash, edit, write, MCP
 * or other tools during /goalsec; their availability is controlled by Pi.
 *
 * -----------------------------------------------------------------------
 * Write discipline
 * -----------------------------------------------------------------------
 *
 * A settings file is small, single-valued, and user-controlled, so it is
 * written in place with `writeFileSync` — NOT via temp-file + rename, which is
 * the exFAT hazard the store avoids (see store.ts). A crash mid-write leaves a
 * truncated JSON document, which the reader treats as "unreadable → defaults",
 * so the failure mode is a lost preference rather than a broken project.
 */

import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { REPORT_LANGUAGES, type ReportLanguage, isReportLanguage } from "./reportText.js";

import { SEC_STATE_DIR_NAME, STATE_DIR_NAME, resolveRunDir, secBaseDir, secStateDir } from "./store.js";

export const SETTINGS_NAME = "settings.json";

export interface HypothesisSettings {
  /**
   * Consent gate for `command` probes. TRUE by default, and deliberately so.
   *
   * WHAT THE GATE ACTUALLY GUARDS: `sec_verify` runs one shell command, and the command string is
   * written by the MODEL. It executes in the audited project, as the operator, once per verification —
   * bounded by `commandTimeoutMs` and `maxOutputChars`, and gated on an `expect` stated before the run.
   * This setting gates only sec_verify, in both /loopsec and /goalsec.
   * It does not gate Pi's own or other extensions' tools.
   *
   * Set it to `false` in a project's own `.pi-loopsec/settings.json` for a target that must not be
   * probed: a live production system, a shared database, anything where a PoC has side effects.
   */
  allowCommandProbes: boolean;
  /** Hard ceiling for one command probe, in milliseconds. */
  commandTimeoutMs: number;
  /** Optional active audit time budget. 0 leaves the run uncapped by time. */
  maxActiveMs: number;
  /** Optional wall-clock budget for one in-flight round. 0 leaves a round uncapped. */
  maxRoundMs: number;
  /** Optional model token budget for one in-flight round. 0 leaves it uncapped. */
  maxRoundTokens: number;
  /** Optional completed tool-call budget for one in-flight round. 0 leaves it uncapped. */
  maxRoundToolCalls: number;
  /** Optional per-run artifact disk budget. 0 leaves artifact storage uncapped. */
  maxArtifactBytes: number;
  /** Optional model cost budget in US cents. 0 leaves cost uncapped. */
  maxCostCents: number;
  /** Enables the audited sec_delegate bridge by default; off disables only this bridge. */
  subagentMode: "off" | "on";
  maxActiveSubagents: number;
  maxSubagentTasksPerRun: number;
  subagentTimeoutMs: number;
  /** Hard cap on captured output per probe (characters, after truncation). */
  maxOutputChars: number;
  /** Maximum redacted output retained from one sec_exec command. */
  maxExecutionOutputBytes: number;
  /** Hard cap on grep matches returned. */
  maxGrepMatches: number;
  /** Lines of context captured around a location probe. */
  locationContext: number;
  /** Hard cap on how many files a grep probe will open. */
  maxFilesScanned: number;
  /**
   * How often the coverage walk runs.
   *
   * It walks the project tree (up to `maxFilesScanned`) on every tick, and its output goes only into the
   * report — the model never sees it and no loop decision reads it. Five rounds keeps the operator's report
   * fresh enough while a long run stops paying a full tree walk per round. `/loopsec report` always walks.
   */
  coverageEveryRounds: number;
  /**
   * Pause after this many consecutive rounds with NO tool call at all. 0 disables it.
   *
   * The declared SDK reports nothing about WHY a turn ended, so an exhausted quota, a dead network or a
   * killed session all look alike from here: a round in which the model called nothing. What the loop used
   * to do with that was keep sending briefs — burning whatever quota was left — and then, once the stall
   * counter filled, STOP with "the well looks dry". That is a false statement about the project, and the
   * report printed it.
   *
   * Pausing instead is the honest response: nothing was concluded, the run is resumable, and the reason
   * names the likely cause instead of blaming the code.
   */
  pauseOnSilentRounds: number;
  /** Hard cap on the size of one file a probe will read (bytes). */
  maxFileBytes: number;
  /** Hard cap on the total lines a grep probe will examine. */
  maxLinesScanned: number;
  /**
   * Paragraphs per recon segment (stage 6).
   *
   * The design calls for 3–5 and the value is clamped to that range: below 3 a
   * segment is too thin to carry an attack surface, above 5 it spans several
   * unrelated parts of the project and the hypotheses it produces drift.
   */
  reconSegmentParagraphs: number;
  /**
   * Rounds spent PURSUING each high-or-worse confirmed finding for depth.
   *
   * 0 disables the pursue round entirely. The default is 2 because depth is the
   * expensive round: it is the one that does not advance the breadth-first sweep,
   * so it is budgeted per finding rather than run until the tree runs out.
   *
   * A pursue round that produces no new hypothesis closes the pursuit there, so
   * this is a ceiling, not a quota.
   */
  pursueRounds: number;
  /**
   * How many PURSUIT rounds one finding's blockers may cost.
   *
   * A finding that is REAL but GATED is the most valuable thing a run can hold — closing the gate
   * converts it into the objective — so the loop attacks its precondition BEFORE going back to the
   * work list. This is the budget that stops that from becoming a way to sit on one finding for the
   * rest of the run: past it the finding is left as a near miss, with the reason recorded, and the
   * loop returns to the plan.
   *
   * Distinct from `pursueRounds` (which is the DEPTH budget for one surface item): they bound two
   * different axes — a place versus a finding's precondition — and an operator may well want more
   * of one than the other.
   */
  pursuitRounds: number;
  /**
   * How many RECON rounds the run takes before it starts enumerating.
   *
   * One round was the original design and it was one model turn: on a 4,000-file project that
   * is a SAMPLE, and everything downstream is bounded by what the sample noticed — the
   * surface list, every analyze round, and the report's coverage section. Two rounds buys the
   * thing one round cannot: the first maps the project, the second reads the REQUEST LIFECYCLE
   * (entry → middleware/auth → handler → data layer) and the auth wiring, which is what
   * pre-auth findings actually turn on. Higher values spend more rounds on understanding
   * (3 = also build a sink catalogue for the objective's class).
   *
   * The notes are APPEND-ONLY, so more rounds can only WIDEN the run's ceiling — a later
   * section can add the part the first pass missed, and can never shrink what was already
   * recorded.
   */
  reconRounds: number;
  /**
   * How many rounds the ENUMERATION phase gets before the first analysis round.
   *
   * One round is one model turn, and asking it for 20-30 located coordinates in a single turn means each
   * got a twentieth of the turn's attention — which is exactly how a work list fills with places nobody
   * really looked at. Spread over two rounds the volume halves per round and the second round can RE-RANK
   * with what the first one learned, which is the judgement the plan order is supposed to encode.
   *
   * 1 gives the phase one round (the spike); 0 DISABLES the phase entirely, which restores the old lazy
   * enumeration — the run lists only when the work list is empty. Higher values (3) also build a sink
   * catalogue. Each extra round is a full model turn.
   */
  surfaceRounds: number;
  /**
   * How long a round lock may be held before another process takes it over.
   *
   * A process killed mid-round leaves the lock behind. Without a TTL the run would be blocked forever by
   * a dead owner; with one too short, two windows can both work a round. Ten minutes is longer than any
   * single round should take and shorter than an operator would wait before checking.
   */
  lockTtlMs: number;
  /**
   * May a probe run a command that MUTATES state?
   *
   * `allowCommandProbes` says "this project may be probed at all". This one says "…and a probe may
   * change something", which is a different decision: `DELETE`, `DROP`, `TRUNCATE`, `UPDATE`,
   * `rm -rf` against a live service are not experiments, they are incidents. Refused by default while
   * probes are on, so a model's slip on a target that happens to be connected to real data is a refused
   * round instead of a lost table.
   *
   * Read-only probes are unaffected: `curl`, `python3 poc.py`, `SELECT`, `cat` all pass.
   */
  allowDestructiveProbes: boolean;
  /**
   * The language of the REPORT's own scaffolding.
   *
   * Only the scaffolding: the headings, the labels, the method section. The
   * findings themselves are the model's words and are recorded verbatim in
   * whatever language it wrote them — see reportText.ts for why translating
   * those would launder the evidence. This setting ALSO drives the instruction
   * in the round brief that tells the model which language to write in, because
   * a Chinese report full of English assertions is not a Chinese report.
   */
  reportLanguage: ReportLanguage;
  /**
   * The language tag a code fence in the REPORT opens with. `"c"` by default.
   *
   * The audit targets this was built for are mostly C, and a fence with no tag gets no
   * highlighting in any viewer — so the default is the language the code is usually in
   * rather than nothing.
   *
   * It applies to the CONTENT fences: the artifact, the PoC and the call chain. An empty
   * string turns the tag off. It is one setting rather than one per fence because a
   * reader who wants highlighting wants it everywhere, and because a report whose
   * evidence block is tagged and whose PoC block is not looks like a bug.
   *
   * A tag is a HINT to the viewer, never a claim about the file: the evidence may be
   * Java, XML or a shell transcript, and tagging it `c` costs nothing but the wrong
   * colour on a few tokens.
   */
  fenceLanguage: string;
}

export const DEFAULT_SETTINGS: HypothesisSettings = {
  // ON BY DEFAULT, for the environment this mode is built for: an authorised audit where the
  // difference between "I read the sink" and "I made it fire" is the entire product. OFF meant every
  // report was a page of static claims until somebody remembered a config command, and a setting that
  // has to be re-typed per project is a setting that is usually missing.
  //
  // The gate still exists and still matters: `allowCommandProbes: false` remains the way to say "this
  // target must not be probed", set it in the project's own settings.json and it overrides this. What
  // changed is which side of the gate you get for free.
  //
  // Bounds are raised with it: 300s because a real PoC against a live service is slow (startup,
  // first-request JIT, a DB connect), and 20k characters because 8k truncated stack traces and
  // response bodies mid-line — the part that proved the finding was the part that got cut.
  allowCommandProbes: true,
  commandTimeoutMs: 300_000,
  maxActiveMs: 0,
  maxRoundMs: 0,
  maxRoundTokens: 0,
  maxRoundToolCalls: 0,
  maxArtifactBytes: 0,
  maxCostCents: 0,
  subagentMode: "on",
  maxActiveSubagents: 3,
  maxSubagentTasksPerRun: 24,
  subagentTimeoutMs: 1_800_000,
  maxOutputChars: 20_000,
  maxExecutionOutputBytes: 20_000_000,
  maxGrepMatches: 50,
  locationContext: 6,
  maxFilesScanned: 4_000,
  coverageEveryRounds: 5,
  pauseOnSilentRounds: 3,
  maxFileBytes: 2_000_000,
  maxLinesScanned: 400_000,
  reconSegmentParagraphs: 4,
  pursueRounds: 2,
  // THREE, not two. The gate that was actually cracked on a real run needed three moves: re-check
  // the premise (the "sandbox" was not a sandbox), enumerate alternative entries, then find that the
  // guard and the handler read different parameter sources. Two rounds is enough to look, not enough
  // to break. The model can always close early with `pursuitClosed` once it concludes.
  pursuitRounds: 3,
  reconRounds: 2,
  surfaceRounds: 2,
  lockTtlMs: 1_800_000,
  allowDestructiveProbes: false,
  // zh by default: this extension's operating instructions are Chinese-first,
  // and a report nobody on the team can read is not a deliverable.
  reportLanguage: "zh",
  // Most audit targets are C; a bare fence gets no highlighting at all.
  fenceLanguage: "c",
};

/**
 * Directory names a probe never descends into.
 *
 * `.pi-hypothesis` and `.pi-loopsec` are excluded because probing the audit's own
 * state would let a hypothesis "find" its own record and self-confirm — the tree
 * would become evidence for itself.
 */
export const PROBE_SKIP_DIRS: readonly string[] = [
  // VCS and this extension's own state
  ".git",
  ".pi-hypothesis",
  ".pi-loopsec",
  // JavaScript / TypeScript
  "node_modules",
  "bower_components",
  ".next",
  ".nuxt",
  "dist",
  "build",
  "out",
  "coverage",
  ".cache",
  // PHP (Composer) and Go
  "vendor",
  // JVM
  "target",
  ".gradle",
  ".mvn",
  // Python
  ".venv",
  "venv",
  "env",
  "__pycache__",
  ".tox",
  ".mypy_cache",
  ".pytest_cache",
  ".ruff_cache",
  // Apple / Rust / .NET / Terraform
  "Pods",
  ".cargo",
  "obj",
  ".terraform",
  ".stack-work",
];

/**
 * Why `vendor` and friends are in the list, in one line:
 *
 * Field report (2026-09-21, Centreon Web): the project has 7062 files under
 * `vendor/` and 6516 of its own, while the default file budget is 4000. An
 * unscoped grep therefore spent its ENTIRE budget inside dependencies and never
 * reached `src/` — so every probe looking for something in the project's own
 * code reported "absent", which reads as "the check is missing" and can confirm
 * a hypothesis that the code contradicts.
 *
 * The budget is not the bug; walking dependencies with it is. A dependency tree
 * is not the audited surface.
 */
export const PROBE_SKIP_DIRS_NOTE =
  "dependency, build and cache directories are skipped: they are not the audited surface, and walking them spends the file budget before the project's own code is reached";

export function settingsPath(projectRoot: string): string {
  // The WRITE target belongs to the ACTIVE run: a deep run's `config` must not rewrite the parent's
  // file. On the main run the old precedence still holds — an EXISTING .pi-loopsec/settings.json wins,
  // then an existing .pi-hypothesis/settings.json (a project that ran the old modes keeps its settings
  // readable), otherwise the sec path, because this extension's only writes belong beside its own
  // state and a settings save must not create a .pi-hypothesis/ in a project that never had one.
  const activeDir = secStateDir(projectRoot);
  const baseDir = secBaseDir(projectRoot);
  if (path.resolve(activeDir) !== path.resolve(baseDir)) return path.join(activeDir, SETTINGS_NAME);
  const secFile = path.join(baseDir, SETTINGS_NAME);
  try {
    if (fs.existsSync(secFile)) return secFile;
    const hypFile = path.join(projectRoot, STATE_DIR_NAME, SETTINGS_NAME);
    if (fs.existsSync(hypFile)) return hypFile;
  } catch {
    /* fall through to the sec path */
  }
  return secFile;
}

/**
 * The settings files to read, LOWEST priority first.
 *
 * A DEEP RUN OVERRIDES ITS PARENT, IT DOES NOT REPLACE IT. `deep/F-0008/settings.json` may set
 * `reconRounds: 1` and must still inherit `allowCommandProbes`, the probe timeout, the output bound and
 * the language from `.pi-loopsec/settings.json`. Reading only the first file that exists would silently
 * forbid `sec_verify` inside every deep run — a setting nobody changed and nobody could see.
 */
function settingsLayers(projectRoot: string, runDir?: string): string[] {
  // THE USER LAYER IS LOWEST PRIORITY, and it exists because three of these settings are worth
  // setting ONCE: the probe timeout and the output cap have no safety meaning at all, and
  // `allowCommandProbes` is an operator decision ("on this machine, the audit may execute PoCs")
  // rather than a per-repository property. A project file still overrides it — a target that must not
  // be probed says so locally.
  const layers: string[] = [];
  try {
    const userFile = userSettingsPath();
    if (fs.existsSync(userFile)) layers.push(userFile);
  } catch {
    /* no user layer — the project's own settings and the defaults still apply */
  }
  const baseDir = secBaseDir(projectRoot);
  const activeDir = runDir === undefined ? secStateDir(projectRoot) : resolveRunDir(projectRoot, runDir) ?? baseDir;
  const secBase = path.join(baseDir, SETTINGS_NAME);
  const legacy = path.join(projectRoot, STATE_DIR_NAME, SETTINGS_NAME);
  try {
    // `.pi-loopsec` wins over `.pi-hypothesis`; they are alternatives for the SAME layer, never stacked.
    if (fs.existsSync(secBase)) layers.push(secBase);
    else if (fs.existsSync(legacy)) layers.push(legacy);
  } catch {
    /* nothing readable — the defaults stand */
  }
  if (path.resolve(activeDir) !== path.resolve(baseDir)) {
    const own = path.join(activeDir, SETTINGS_NAME);
    try {
      if (fs.existsSync(own)) layers.push(own);
    } catch {
      /* the parent layer still applies */
    }
  }
  return layers;
}

export interface LoadedSettings {
  settings: HypothesisSettings;
  /** Where the values came from — so a UI can say "these are defaults". */
  source: "file" | "defaults" | "partial";
  /** Present when the file exists but could not be used. */
  error?: string;
  /**
   * The files that were actually applied, LOWEST priority first.
   *
   * Carried so a caller can say WHERE a value came from. That matters for one setting above all:
   * `allowCommandProbes` means "the audit loop may execute commands on this machine", and an operator
   * who set it once for every project should still be able to see that this project is running on a
   * GLOBAL consent rather than its own. A gate nobody can locate is indistinguishable from no gate.
   */
  layers?: string[];
  /** Which file supplied each key — only for keys that differ between layers or come from a file. */
  provenance?: Partial<Record<keyof HypothesisSettings, string>>;
}

/**
 * The USER-level settings directory: one consent for every project.
 *
 * `PI_LOOPSC_HOME` overrides it, which exists so tests do not depend on the operator's home directory
 * (and so a shared machine can keep the audits' consent apart).
 */
export function userSettingsDir(): string {
  const override = process.env.PI_LOOPSC_HOME;
  if (override && override.trim()) return override.trim();
  return path.join(os.homedir(), SEC_STATE_DIR_NAME);
}

export function userSettingsPath(): string {
  return path.join(userSettingsDir(), SETTINGS_NAME);
}

/**
 * Load settings, falling back to defaults on anything unusable.
 *
 * Never throws: an unreadable or corrupt settings file must not stop an audit,
 * and silently ignoring a CORRUPT file would hide the user's intent — hence
 * `error` and `source` are reported rather than swallowed.
 */
/**
 * The report language, read from the project's settings.
 *
 * Read per call rather than cached: the operator can change it mid-run with
 * `/loopsec config reportLanguage=en`, and a report that keeps coming out in the
 * old language after that is a setting that looks broken.
 *
 * Lives here rather than in loop.ts because BOTH report writers need it —
 * `writeReport` and `writeSecReport` — and loop.ts imports sec.ts, so sec.ts cannot
 * import loop.ts back.
 */
/** The fence tag, read per call for the same reason `reportLanguageOf` is. */
export function fenceLanguageOf(projectRoot: string): string {
  try {
    return loadSettings(projectRoot).settings.fenceLanguage;
  } catch {
    return "c";
  }
}

export function reportLanguageOf(projectRoot: string): ReportLanguage {
  try {
    return loadSettings(projectRoot).settings.reportLanguage;
  } catch {
    return "zh";
  }
}

/**
 * Whether `sec_verify` is enabled — read per call, like the language.
 *
 * The report needs it because it names the same depth reasons the loop ranks with, and `unproven`
 * only exists when a probe is possible. Falls back to `false` on a settings error: under-reporting a
 * depth reason is survivable, inventing one is not.
 */
export function allowCommandProbesOf(projectRoot: string): boolean {
  try {
    return loadSettings(projectRoot).settings.allowCommandProbes === true;
  } catch {
    return false;
  }
}

/** The per-finding depth budget, so the report can print `已花 N/M 轮`. */
export function allowDestructiveProbesOf(projectRoot: string): boolean {
  try {
    return loadSettings(projectRoot).settings.allowDestructiveProbes === true;
  } catch {
    return false;
  }
}

export function pauseOnSilentRoundsOf(projectRoot: string): number {
  try {
    return loadSettings(projectRoot).settings.pauseOnSilentRounds;
  } catch {
    return DEFAULT_SETTINGS.pauseOnSilentRounds;
  }
}

export function coverageEveryRoundsOf(projectRoot: string): number {
  try {
    return loadSettings(projectRoot).settings.coverageEveryRounds;
  } catch {
    return DEFAULT_SETTINGS.coverageEveryRounds;
  }
}

export function lockTtlMsOf(projectRoot: string): number {
  try {
    return loadSettings(projectRoot).settings.lockTtlMs;
  } catch {
    return DEFAULT_SETTINGS.lockTtlMs;
  }
}

export function pursuitRoundsOf(projectRoot: string): number {
  try {
    return loadSettings(projectRoot).settings.pursuitRounds;
  } catch {
    return DEFAULT_SETTINGS.pursuitRounds;
  }
}

export function loadSettings(projectRoot: string, runDir?: string): LoadedSettings {
  const files = settingsLayers(projectRoot, runDir);
  const settings = { ...DEFAULT_SETTINGS };
  const provenance: Partial<Record<keyof HypothesisSettings, string>> = {};
  let partial = false;
  let error: string | undefined;
  let applied = 0;
  for (const file of files) {
    let text: string;
    try {
      text = fs.readFileSync(file, "utf-8");
    } catch (e) {
      error = e instanceof Error ? e.message : String(e);
      continue;
    }
    let raw: unknown;
    try {
      raw = JSON.parse(text);
    } catch (e) {
      error = `${file} is not valid JSON (${e instanceof Error ? e.message : String(e)})`;
      continue;
    }
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      error = `${file} must be a JSON object`;
      continue;
    }
    applied++;
    const before = { ...settings };
    if (applySettingsObject(raw as Record<string, unknown>, settings)) partial = true;
    // Record only what this layer actually CHANGED, so provenance answers "who set this" rather than
    // "who mentioned it". A layer repeating an inherited value is not the source of that value.
    for (const key of Object.keys(settings) as (keyof HypothesisSettings)[]) {
      if (settings[key] !== before[key]) provenance[key] = file;
    }
  }
  // A broken layer is REPORTED and the ones below it still apply: a corrupt deep-run file must not
  // take the parent's `allowCommandProbes` down with it.
  const withError = error ? { error } : {};
  if (applied === 0) {
    return { settings: { ...DEFAULT_SETTINGS }, source: "defaults", layers: files, ...withError };
  }
  return { settings, source: partial ? "partial" : "file", layers: files, provenance, ...withError };
}

/** Apply ONE settings file on top of what is already loaded. Returns true when a field was present
 *  but unusable, so the caller can report "partial" instead of pretending it was clean. */
function applySettingsObject(o: Record<string, unknown>, settings: HypothesisSettings): boolean {
  let partial = false;

  const bool = (key: keyof HypothesisSettings): void => {
    if (key in o) {
      if (typeof o[key] === "boolean") settings[key] = o[key] as never;
      else partial = true;
    }
  };
  const num = (key: keyof HypothesisSettings, min: number, max: number): void => {
    if (key in o) {
      const value = o[key];
      if (typeof value === "number" && Number.isFinite(value)) {
        settings[key] = Math.min(max, Math.max(min, Math.floor(value))) as never;
      } else {
        partial = true;
      }
    }
  };

  bool("allowCommandProbes");
  bool("allowDestructiveProbes");
  const str = (key: keyof HypothesisSettings, valid: (v: unknown) => boolean): void => {
    if (key in o) {
      if (valid(o[key])) settings[key] = o[key] as never;
      else partial = true;
    }
  };
  str("reportLanguage", isReportLanguage);
  str("subagentMode", (v) => v === "off" || v === "on");
  // A language tag is a token, not free text: letters, digits, `+`, `-`, `#` and `.`
  // cover every tag a viewer understands (c, cpp, objective-c, c#, f#, sh).
  str("fenceLanguage", (v) => typeof v === "string" && /^[A-Za-z0-9+#.-]*$/.test(v));
  num("commandTimeoutMs", 1_000, 3_600_000);
  num("maxActiveMs", 0, 604_800_000);
  num("maxRoundMs", 0, 86_400_000);
  num("maxRoundTokens", 0, 100_000_000);
  num("maxRoundToolCalls", 0, 100_000);
  num("maxArtifactBytes", 0, 1_000_000_000_000);
  num("maxCostCents", 0, 1_000_000);
  num("maxActiveSubagents", 1, 16);
  num("maxSubagentTasksPerRun", 1, 500);
  num("subagentTimeoutMs", 10_000, 86_400_000);
  num("maxOutputChars", 200, 500_000);
  num("maxExecutionOutputBytes", 1_024, 1_000_000_000);
  num("maxGrepMatches", 1, 5_000);
  num("locationContext", 0, 200);
  num("maxFilesScanned", 1, 200_000);
  num("coverageEveryRounds", 1, 100);
  num("pauseOnSilentRounds", 0, 20);
  num("maxFileBytes", 1_024, 200_000_000);
  num("maxLinesScanned", 100, 20_000_000);
  // Clamped to the design's 3–5 range rather than to an arbitrary bound.
  num("reconSegmentParagraphs", 3, 5);
  num("pursueRounds", 0, 5);
  // 0 disables the pursuit of a finding's blockers entirely (the finding is filed as a near miss).
  num("pursuitRounds", 0, 5);
  // Capped at 5: past that the rounds are re-reading, not understanding, and the plateau
  // no longer protects the run because a re-read can still add a sentence.
  num("reconRounds", 1, 5);
  // Zero is allowed and means "no phase": the work list is filled lazily, only when it empties — which is
  // what every run did before the phase existed. Same ceiling reason as reconRounds otherwise.
  num("surfaceRounds", 0, 4);
  num("lockTtlMs", 10_000, 3_600_000);

  return partial;
}

/**
 * Merge a patch into the settings file.
 *
 * Only the keys present in `patch` are written; the rest keep whatever the file
 * already had (or the defaults, when the file did not exist). Writing the whole
 * resolved object would silently persist defaults for keys the user never set,
 * which then look like deliberate choices.
 */
export function saveSettings(
  projectRoot: string,
  patch: Partial<HypothesisSettings>,
  opts: { global?: boolean } = {},
): { ok: boolean; errors: string[]; settings?: HypothesisSettings } {
  const errors: string[] = [];
  const validated: Partial<HypothesisSettings> = {};

  for (const [key, value] of Object.entries(patch) as [keyof HypothesisSettings, unknown][]) {
    if (!(key in DEFAULT_SETTINGS)) {
      errors.push(`unknown setting "${key}" (known: ${Object.keys(DEFAULT_SETTINGS).join(", ")})`);
      continue;
    }
    if (typeof DEFAULT_SETTINGS[key] === "boolean") {
      if (typeof value !== "boolean") errors.push(`${key} must be true or false`);
      else validated[key] = value as never;
      continue;
    }
    if (typeof DEFAULT_SETTINGS[key] === "string") {
      // Validated against the setting's OWN domain, not just "is a string": a
      // typo like "cn" would otherwise be written and then silently fall back to
      // the default on every read, which looks like the setting is being ignored.
      if (key === "reportLanguage" && !isReportLanguage(value)) {
        errors.push(`reportLanguage must be one of: ${REPORT_LANGUAGES.join(", ")}`);
      } else if (key === "subagentMode" && value !== "off" && value !== "on") {
        errors.push("subagentMode must be off or on");
      } else {
        validated[key] = value as never;
      }
      continue;
    }
    if (typeof value !== "number" || !Number.isFinite(value)) {
      errors.push(`${key} must be a number`);
      continue;
    }
    validated[key] = value as never;
  }
  if (errors.length > 0) return { ok: false, errors };

  // Re-read so unknown/extra keys already in the file are preserved verbatim.
  let existing: Record<string, unknown> = {};
  // `--global` writes the USER layer, so one consent covers every project on this machine. The project
  // file is not touched: a per-target setting the operator already made stays authoritative.
  const file = opts.global ? userSettingsPath() : settingsPath(projectRoot);
  try {
    if (fs.existsSync(file)) {
      const parsed: unknown = JSON.parse(fs.readFileSync(file, "utf-8"));
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) existing = parsed as Record<string, unknown>;
    }
  } catch {
    // A corrupt file is replaced by the patch alone; the load path already
    // reported the corruption, and refusing to write would strand the user.
  }

  const next = { ...existing, ...validated };
  try {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    // In place, no rename: the exFAT-safe choice for a small single-valued file.
    fs.writeFileSync(file, JSON.stringify(next, null, 2) + "\n", "utf-8");
  } catch (error) {
    return { ok: false, errors: [`could not write ${file}: ${error instanceof Error ? error.message : String(error)}`] };
  }

  return { ok: true, errors: [], settings: loadSettings(projectRoot).settings };
}
