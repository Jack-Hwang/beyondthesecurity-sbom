"use strict";

/*
 * BTS-SBOM VS Code extension — minimal, dependency-free (plain JS, Node/VS Code builtins only).
 *
 * What it does: runs `python -m bts_sbom_app scan <workspace-folder> --json --out <storage>/evidence
 * --no-llm [--offline]` (verified against the real CLI via `python -m bts_sbom_app -h` / `scan -h` — see
 * CLAUDE.md-adjacent notes in the repo's docs/RUNBOOK.md for the full verb list) and turns the resulting
 * per-package vulnerability findings (read from the run's `artifacts.record` JSON file) into VS Code
 * diagnostics, grouped by the manifest/lockfile file(s) BTS-SBOM attributes each finding to.
 *
 * Line numbers are best-effort: BTS-SBOM's record does not carry a line number for a dependency finding (it
 * carries the file(s) the component/advisory was found in), so this extension searches the named file's
 * text for a line containing the package name and anchors the diagnostic there; when nothing matches, the
 * diagnostic is anchored at line 1 and the message still names the file via the diagnostic's source file.
 *
 * Commands: "BTS-SBOM: Scan Workspace" (btsSbom.scanWorkspace), "BTS-SBOM: Clear Findings"
 * (btsSbom.clearFindings). A status bar item runs a scan on click. See package.json for settings
 * (pythonPath, offline, extraArgs, scanOnSave, minSeverity).
 */

const vscode = require("vscode");
const cp = require("child_process");
const path = require("path");
const fs = require("fs");

const SEVERITY_ORDER = { LOW: 0, MEDIUM: 1, HIGH: 2, CRITICAL: 3 };
const SEVERITY_MAP = {
  CRITICAL: vscode.DiagnosticSeverity.Error,
  HIGH: vscode.DiagnosticSeverity.Error,
  MEDIUM: vscode.DiagnosticSeverity.Warning,
  LOW: vscode.DiagnosticSeverity.Information,
};

const MANIFEST_BASENAMES = new Set(["package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "pom.xml", "go.mod", "go.sum", "gemfile.lock", "cargo.lock"]);

let diagnosticCollection;
let statusBarItem;
let outputChannel;

function activate(context) {
  diagnosticCollection = vscode.languages.createDiagnosticCollection("bts-sbom");
  outputChannel = vscode.window.createOutputChannel("BTS-SBOM");
  statusBarItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 100);
  statusBarItem.text = "BTS-SBOM";
  statusBarItem.tooltip = "Run a BTS-SBOM scan of this workspace";
  statusBarItem.command = "btsSbom.scanWorkspace";
  statusBarItem.show();

  context.subscriptions.push(
    diagnosticCollection,
    outputChannel,
    statusBarItem,
    vscode.commands.registerCommand("btsSbom.scanWorkspace", () => runScan(context)),
    vscode.commands.registerCommand("btsSbom.clearFindings", () => {
      diagnosticCollection.clear();
      vscode.window.setStatusBarMessage("BTS-SBOM: findings cleared", 3000);
    })
  );

  if (vscode.workspace.getConfiguration("btsSbom").get("scanOnSave")) {
    context.subscriptions.push(
      vscode.workspace.onDidSaveTextDocument((doc) => {
        if (isManifestLike(doc.fileName)) runScan(context);
      })
    );
  }
}

function isManifestLike(fileName) {
  const base = path.basename(fileName).toLowerCase();
  return (base.startsWith("requirements") && base.endsWith(".txt")) || MANIFEST_BASENAMES.has(base);
}

function storagePath(context) {
  const uri = context.storageUri || context.globalStorageUri;
  return uri ? uri.fsPath : path.join(require("os").tmpdir(), "bts-sbom-vscode");
}

function runScan(context) {
  const folders = vscode.workspace.workspaceFolders;
  if (!folders || folders.length === 0) {
    vscode.window.showWarningMessage("BTS-SBOM: open a folder first.");
    return;
  }
  const root = folders[0].uri.fsPath;
  const config = vscode.workspace.getConfiguration("btsSbom");
  const pythonPath = config.get("pythonPath") || "python";
  const offline = config.get("offline") !== false;
  const extraArgs = config.get("extraArgs") || [];
  const storage = storagePath(context);
  const outDir = path.join(storage, "evidence");

  try {
    fs.mkdirSync(outDir, { recursive: true });
  } catch (mkErr) {
    vscode.window.showErrorMessage("BTS-SBOM: could not create the evidence output folder: " + mkErr.message);
    return;
  }

  const args = ["-m", "bts_sbom_app", "scan", root, "--json", "--out", outDir, "--no-llm"];
  if (offline) args.push("--offline");
  for (const a of extraArgs) args.push(String(a));

  statusBarItem.text = "$(sync~spin) BTS-SBOM: scanning...";
  outputChannel.appendLine("> " + pythonPath + " " + args.join(" "));

  // Never run from the workspace: `python -m` imports from its working folder first, so a module the scanned project
  // ships (json.py, a bts_sbom_app/ folder, ...) would be executed. The project is only ever passed as the target.
  const checkout = findCheckout(config);
  const cwd = checkout || storage;
  const env = Object.assign({}, process.env, { PYTHONSAFEPATH: "1" });
  if (checkout) env.PYTHONPATH = env.PYTHONPATH ? checkout + path.delimiter + env.PYTHONPATH : checkout;
  // the advisory cache defaults to the working folder: name it, so it is never one the scanned project supplies
  if (!env.BTS_SBOM_OSV_DB_PATH) env.BTS_SBOM_OSV_DB_PATH = path.join(cwd, "bts_sbom_osv_local.db");

  cp.execFile(pythonPath, args, { cwd, env, maxBuffer: 1024 * 1024 * 64 }, (err, stdout, stderr) => {
    statusBarItem.text = "BTS-SBOM";
    if (stderr) outputChannel.appendLine(stderr);
    if (err && !stdout) {
      const hint = String(stderr).indexOf("No module named bts_sbom_app") >= 0 ? " Set btsSbom.repoPath to your BTS-SBOM checkout." : "";
      vscode.window.showErrorMessage("BTS-SBOM scan failed to run (see Output > BTS-SBOM): " + err.message + hint);
      outputChannel.appendLine(String(err));
      return;
    }

    let summary;
    try {
      summary = JSON.parse(stdout);
    } catch (parseErr) {
      vscode.window.showErrorMessage("BTS-SBOM: could not parse scan output as JSON (see Output > BTS-SBOM).");
      outputChannel.appendLine(stdout);
      return;
    }

    if (summary && summary.error) {
      vscode.window.showErrorMessage("BTS-SBOM scan failed: " + summary.error);
      outputChannel.appendLine(String(summary.error));
      return;
    }

    const recordPath = summary && summary.artifacts && summary.artifacts.record;
    if (!recordPath || !fs.existsSync(recordPath)) {
      vscode.window.showWarningMessage("BTS-SBOM: scan finished but produced no record file.");
      return;
    }

    let record;
    try {
      record = JSON.parse(fs.readFileSync(recordPath, "utf8"));
    } catch (readErr) {
      vscode.window.showErrorMessage("BTS-SBOM: could not read the record file: " + readErr.message);
      return;
    }

    publishDiagnostics(root, record, config, err ? "the scan exited with status " + err.code : "");
  });
}

function publishDiagnostics(root, record, config, failure) {
  diagnosticCollection.clear();
  const minName = String(config.get("minSeverity") || "LOW").toUpperCase();
  const minSeverity = Object.prototype.hasOwnProperty.call(SEVERITY_ORDER, minName) ? SEVERITY_ORDER[minName] : 0;

  const byFile = new Map();
  const vulns = Array.isArray(record.vulns) ? record.vulns : [];
  for (const v of vulns) {
    const sevName = String(v.severity || "LOW").toUpperCase();
    const sevRank = Object.prototype.hasOwnProperty.call(SEVERITY_ORDER, sevName) ? SEVERITY_ORDER[sevName] : 0;
    if (sevRank < minSeverity) continue;

    const files = Array.isArray(v.files) && v.files.length ? v.files : [null];
    for (const relFile of files) {
      const absFile = relFile ? (path.isAbsolute(relFile) ? relFile : path.join(root, relFile)) : path.join(root, "<unknown file>");
      const line = relFile ? findLineForPackage(absFile, v.package) : 0;
      const message = v.package + "@" + v.version + ": " + (v.summary || v.id || "finding") +
        (v.fixed_version ? " (fixed in " + v.fixed_version + ")" : "") + " [" + (v.id || "") + "]";
      const range = new vscode.Range(line, 0, line, 240);
      const diag = new vscode.Diagnostic(range, message, SEVERITY_MAP[sevName] || vscode.DiagnosticSeverity.Information);
      diag.source = "bts-sbom";
      diag.code = v.id || undefined;
      if (!byFile.has(absFile)) byFile.set(absFile, []);
      byFile.get(absFile).push(diag);
    }
  }

  for (const [absFile, diags] of byFile.entries()) {
    diagnosticCollection.set(vscode.Uri.file(absFile), diags);
  }
  vscode.window.setStatusBarMessage("BTS-SBOM: " + vulns.length + " finding(s) across " + byFile.size + " file(s)", 6000);
  const gap = failure || incompleteReason(record);
  if (gap) {
    const message = "BTS-SBOM: " + vulns.length + " finding(s), but " + gap + " - this does not show that the project is clean.";
    outputChannel.appendLine(message);
    vscode.window.showWarningMessage(message);
  }
}

// Why the finding count is not the whole answer, or "" when every component was answered.
function incompleteReason(record) {
  const engine = (record && record.engine) || {};
  const status = engine.data_status;
  if (status === "empty_project") return "no dependency manifest or lockfile was found";
  if (status !== "complete") return "the vulnerability check is incomplete (" + (status || "status not recorded") + ")";
  return engine.vulnerability_presence === "unknown" ? "whether there are vulnerabilities is unknown" : "";
}

// The BTS-SBOM checkout that provides `bts_sbom_app`: the machine setting, else the folder this extension ships in.
function findCheckout(config) {
  for (const candidate of [config.get("repoPath"), path.resolve(__dirname, "..", "..")]) {
    if (candidate && fs.existsSync(path.join(candidate, "bts_sbom_app", "__main__.py"))) return candidate;
  }
  return null;
}

function findLineForPackage(absFile, pkgName) {
  try {
    const text = fs.readFileSync(absFile, "utf8");
    const lines = text.split(/\r?\n/);
    const needle = String(pkgName || "").toLowerCase();
    if (needle) {
      for (let i = 0; i < lines.length; i++) {
        if (lines[i].toLowerCase().indexOf(needle) !== -1) return i;
      }
    }
  } catch (readErr) {
    // file unreadable (deleted, binary, outside the workspace) — fall back to line 0, never throw.
  }
  return 0;
}

function deactivate() {}

module.exports = { activate, deactivate };
