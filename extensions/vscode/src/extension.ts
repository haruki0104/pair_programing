import * as path from 'path';
import * as vscode from 'vscode';

let diagnosticCollection: vscode.DiagnosticCollection;
let outputChannel: vscode.OutputChannel;

const C_CXX_EXTENSIONS = new Set([
  '.c', '.h', '.cpp', '.hpp', '.cc', '.hh', '.cxx', '.hxx',
]);

function isCxxFile(uri: vscode.Uri): boolean {
  const ext = path.extname(uri.fsPath).toLowerCase();
  return C_CXX_EXTENSIONS.has(ext);
}

function getConfig(): vscode.WorkspaceConfiguration {
  return vscode.workspace.getConfiguration('pair-agent');
}

async function runPairAgent(args: string[]): Promise<string> {
  const config = getConfig();
  const pythonPath = config.get<string>('pythonPath', 'python3');

  const workspaceFolders = vscode.workspace.workspaceFolders;
  if (!workspaceFolders) {
    throw new Error('No workspace folder open');
  }
  const rootPath = workspaceFolders[0].uri.fsPath;

  return new Promise<string>((resolve, reject) => {
    const cp = require('child_process');
    const proc = cp.spawn(pythonPath, [
      '-m', 'pair_agent.main',
      ...args,
      rootPath,
    ], {
      cwd: rootPath,
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    let stdout = '';
    let stderr = '';

    proc.stdout.on('data', (data: Buffer) => {
      stdout += data.toString();
    });

    proc.stderr.on('data', (data: Buffer) => {
      stderr += data.toString();
    });

    proc.on('close', (code: number) => {
      if (code === 0) {
        resolve(stdout);
      } else {
        reject(new Error(stderr || `Exit code ${code}`));
      }
    });

    proc.on('error', (err: Error) => {
      reject(err);
    });

    setTimeout(() => {
      proc.kill();
      reject(new Error('Timed out'));
    }, 120000);
  });
}

function parseSarifDiagnostics(sarifText: string): Map<string, vscode.Diagnostic[]> {
  const diagMap = new Map<string, vscode.Diagnostic[]>();

  try {
    const sarif = JSON.parse(sarifText);
    const results = sarif?.runs?.[0]?.results || [];

    for (const result of results) {
      const level = result.level || 'warning';
      const message = result.message?.text || '';
      const locations = result.locations || [];

      for (const loc of locations) {
        const physLoc = loc.physicalLocation || {};
        const artifact = physLoc.artifactLocation || {};
        const region = physLoc.region || {};

        let filePath = artifact.uri || '';
        if (filePath.startsWith('file://')) {
          filePath = filePath.replace('file://', '');
        }

        const line = Math.max(0, (region.startLine || 1) - 1);
        const col = Math.max(0, (region.startColumn || 1) - 1);
        const endLine = region.endLine ? region.endLine - 1 : line;
        const endCol = region.endColumn ? region.endColumn - 1 : col + 1;

        let severity = vscode.DiagnosticSeverity.Warning;
        if (level === 'error') {
          severity = vscode.DiagnosticSeverity.Error;
        } else if (level === 'note') {
          severity = vscode.DiagnosticSeverity.Information;
        } else if (level === 'warning') {
          severity = vscode.DiagnosticSeverity.Warning;
        }

        const diagnostic = new vscode.Diagnostic(
          new vscode.Range(
            new vscode.Position(line, col),
            new vscode.Position(endLine, endCol)
          ),
          message,
          severity
        );
        diagnostic.source = 'pair-agent';
        diagnostic.code = result.ruleId;

        if (!diagMap.has(filePath)) {
          diagMap.set(filePath, []);
        }
        diagMap.get(filePath)!.push(diagnostic);
      }
    }
  } catch (e) {
    outputChannel.appendLine(`Error parsing SARIF: ${e}`);
  }

  return diagMap;
}

async function reviewProject() {
  const enabled = getConfig().get<boolean>('enabled', true);
  if (!enabled) { return; }

  outputChannel.clear();
  outputChannel.show();
  outputChannel.appendLine('Pair Agent: Starting full project review...');

  try {
    const sarifOutput = await runPairAgent(['review', '--format', 'sarif']);
    outputChannel.appendLine('Pair Agent: Analysis complete.');
    outputChannel.appendLine('');

    const diagMap = parseSarifDiagnostics(sarifOutput);
    diagnosticCollection.clear();

    let totalDiags = 0;
    for (const [filePath, diagnostics] of diagMap) {
      const uri = vscode.Uri.file(filePath);
      diagnosticCollection.set(uri, diagnostics);
      totalDiags += diagnostics.length;
    }

    vscode.window.showInformationMessage(
      `Pair Agent: Found ${totalDiags} issue${totalDiags !== 1 ? 's' : ''}`
    );
  } catch (err: any) {
    vscode.window.showErrorMessage(`Pair Agent error: ${err.message}`);
    outputChannel.appendLine(`Error: ${err.message}`);
  }
}

async function reviewFile() {
  const editor = vscode.window.activeTextEditor;
  if (!editor || !isCxxFile(editor.document.uri)) {
    vscode.window.showWarningMessage('Open a C/C++ file first');
    return;
  }

  outputChannel.clear();
  outputChannel.show();
  outputChannel.appendLine('Pair Agent: Reviewing current file...');

  try {
    const sarifOutput = await runPairAgent(['review', '--format', 'sarif']);
    const diagMap = parseSarifDiagnostics(sarifOutput);
    diagnosticCollection.clear();

    let totalDiags = 0;
    for (const [filePath, diagnostics] of diagMap) {
      const uri = vscode.Uri.file(filePath);
      diagnosticCollection.set(uri, diagnostics);
      totalDiags += diagnostics.length;
    }

    vscode.window.showInformationMessage(
      `Pair Agent: Found ${totalDiags} issue${totalDiags !== 1 ? 's' : ''}`
    );
  } catch (err: any) {
    vscode.window.showErrorMessage(`Pair Agent error: ${err.message}`);
    outputChannel.appendLine(`Error: ${err.message}`);
  }
}

async function reviewArchitecture() {
  const feature = await vscode.window.showInputBox({
    prompt: 'Describe the feature you want to add',
    placeHolder: 'e.g. "Add WebSocket support"',
  });

  if (!feature) { return; }

  outputChannel.clear();
  outputChannel.show();
  outputChannel.appendLine(`Pair Agent: Reviewing architecture for: ${feature}`);

  const enabled = getConfig().get<boolean>('enabled', true);
  if (!enabled) { return; }

  try {
    const sarifOutput = await runPairAgent([
      'review', '--format', 'sarif', '--feature', feature,
    ]);
    outputChannel.appendLine('Pair Agent: Architecture review complete.');

    const diagMap = parseSarifDiagnostics(sarifOutput);
    diagnosticCollection.clear();

    for (const [filePath, diagnostics] of diagMap) {
      const uri = vscode.Uri.file(filePath);
      diagnosticCollection.set(uri, diagnostics);
    }

    const diagCount = Array.from(diagMap.values()).reduce(
      (sum, d) => sum + d.length, 0
    );
    vscode.window.showInformationMessage(
      `Pair Agent: Architecture review found ${diagCount} item${diagCount !== 1 ? 's' : ''}`
    );
  } catch (err: any) {
    vscode.window.showErrorMessage(`Pair Agent error: ${err.message}`);
    outputChannel.appendLine(`Error: ${err.message}`);
  }
}

export function activate(context: vscode.ExtensionContext) {
  diagnosticCollection = vscode.languages.createDiagnosticCollection('pair-agent');
  outputChannel = vscode.window.createOutputChannel('Pair Agent');

  context.subscriptions.push(
    vscode.commands.registerCommand('pair-agent.reviewFile', reviewFile),
    vscode.commands.registerCommand('pair-agent.reviewProject', reviewProject),
    vscode.commands.registerCommand('pair-agent.reviewArchitecture', reviewArchitecture),
    vscode.workspace.onDidSaveTextDocument(async (doc) => {
      if (!isCxxFile(doc.uri)) { return; }

      const enabled = getConfig().get<boolean>('enabled', true);
      if (!enabled) { return; }

      try {
        const sarifOutput = await runPairAgent(['review', '--format', 'sarif']);
        const diagMap = parseSarifDiagnostics(sarifOutput);
        diagnosticCollection.clear();
        for (const [filePath, diagnostics] of diagMap) {
          const uri = vscode.Uri.file(filePath);
          diagnosticCollection.set(uri, diagnostics);
        }
      } catch {
        // silent on save
      }
    }),
    diagnosticCollection
  );

  outputChannel.appendLine('Pair Agent extension activated');
}

export function deactivate() {
  if (diagnosticCollection) {
    diagnosticCollection.dispose();
  }
}
