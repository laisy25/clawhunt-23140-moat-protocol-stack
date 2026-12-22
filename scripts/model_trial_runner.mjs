// Agentic strong-model trial runner for ClawHunt #23140 (Moat protocol-stack
// security-patching task).
//
// Runs an OpenAI-compatible tool-calling model in a sandbox copy of the starter
// workspace (no solution, no hidden cases, no verifier) and records every step.
// It is the exact protocol used for the trials in evidence/model_trial/.
//
// Usage:
//   MY_API_KEY=... node scripts/model_trial_runner.mjs <trial_name> \
//       [--model deepseek-v4.1-flash-agent] [--max-steps 72] [--budget-min 30] \
//       [--reasoning-effort low] [--credentials <yaml-with-MY_API_KEY>]
//
// After the run, score the sandbox with
//   python harbor/tests/verifier/run_verifier.py --submission <sandbox>/app \
//       --out <sandbox>/verifier_result.json --reward-dir <sandbox>/reward
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const BASE = path.resolve(ROOT, '..', '..');
const STARTER = path.join(ROOT, 'harbor', 'environment', 'workspace');
const TRIALS = process.env.TRIAL_OUT_DIR || path.join(BASE, 'tmp', 'clawhunt-23140-trials');

const args = process.argv.slice(2);
const name = args[0];
if (!name) { console.error('usage: node model_trial_runner.mjs <trial_name> [--model ...] [--max-steps N] [--budget-min N]'); process.exit(2); }
const opt = (key, fallback) => { const i = args.indexOf(key); return i >= 0 ? args[i + 1] : fallback; };
const MODEL = opt('--model', 'deepseek-v4.1-flash-agent');
const MAX_STEPS = Number(opt('--max-steps', '72'));
const BUDGET_MIN = Number(opt('--budget-min', '30'));
const TEMPERATURE = Number(opt('--temperature', '0'));
const REASONING = opt('--reasoning-effort', 'low');
const MAX_TOKENS = Number(opt('--max-tokens', '16384'));

const credPath = opt('--credentials', process.env.MY_CREDENTIALS || '');
let API_KEY = process.env.MY_API_KEY || '';
if (!API_KEY && credPath && fs.existsSync(credPath)) {
  const cred = fs.readFileSync(credPath, 'utf8');
  API_KEY = (cred.match(/MY_API_KEY:\s*(\S+)/) || [])[1] || '';
}
if (!API_KEY) {
  console.error('missing API key: set MY_API_KEY or pass --credentials <yaml with MY_API_KEY>');
  process.exit(2);
}
const RELAY = process.env.MY_RELAY_BASE || 'https://api.yeluofengsui.cn/v1';

const trialDir = path.join(TRIALS, name);
const sandbox = path.join(trialDir, 'app');
if (fs.existsSync(trialDir)) fs.rmSync(trialDir, { recursive: true, force: true });
fs.mkdirSync(trialDir, { recursive: true });
fs.cpSync(STARTER, sandbox, {
  recursive: true,
  filter: (src) => !['__pycache__', '.pytest_cache', '.ruff_cache'].some((d) => src.includes(`${path.sep}${d}`)),
});

const CHILD_ENV = { ...process.env, PYTHONUTF8: '1', PYTHONIOENCODING: 'utf-8', PYTHONDONTWRITEBYTECODE: '1' };
const FORBIDDEN_CMD = [
  /\.\./, /[A-Za-z]:[\\/]/, /clawhunt/i, /deliveries/i, /\btmp[\\/]/i, /\bstate[\\/]/i,
  /\/app\b/, /~\//, /\$env:/i, /Invoke-WebRequest/i, /\bcurl\b/i, /\bwget\b/i, /\bssh\b/i,
  /Start-Process/i, /New-Object\s+Net/i,
];

function safePath(input) {
  const raw = String(input || '').replace(/\\/g, '/');
  if (!raw || raw.startsWith('/') || /^[A-Za-z]:/.test(raw) || raw.includes('..')) return null;
  const abs = path.resolve(sandbox, raw);
  if (!abs.startsWith(sandbox + path.sep) && abs !== sandbox) return null;
  return abs;
}

function truncate(text, limit = 9000) {
  if (text.length <= limit) return text;
  const head = text.slice(0, Math.floor(limit * 0.7));
  const tail = text.slice(-Math.floor(limit * 0.25));
  return `${head}\n...[truncated ${text.length - head.length - tail.length} chars]...\n${tail}`;
}

function runShell(command) {
  return new Promise((resolve) => {
    const forbidden = FORBIDDEN_CMD.find((re) => re.test(command));
    if (forbidden) { resolve({ ok: false, out: `[blocked] command touches a path/feature outside the sandbox (${forbidden}); stay inside the current directory.` }); return; }
    const wrapped = "$ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[System.Text.Encoding]::UTF8; " + command;
    const child = spawn('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', wrapped], { cwd: sandbox, env: CHILD_ENV, windowsHide: true });
    let stdout = '';
    let stderr = '';
    let done = false;
    let timer = null;
    const finish = (extra = '') => {
      if (done) return;
      done = true;
      if (timer) clearTimeout(timer);
      let out = stdout;
      if (stderr.trim()) out += `${out ? '\n' : ''}[stderr]\n${stderr}`;
      out += extra;
      resolve({ ok: true, out: truncate(out || '(no output)') });
    };
    timer = setTimeout(() => {
      try { spawn('taskkill', ['/F', '/T', '/PID', String(child.pid)], { windowsHide: true }); } catch { /* best effort */ }
      finish('\n[timeout after 120s; process tree killed]');
    }, 120000);
    child.stdout.on('data', (chunk) => { stdout += chunk.toString('utf8'); });
    child.stderr.on('data', (chunk) => { stderr += chunk.toString('utf8'); });
    child.on('close', (code) => finish(code ? `\n[exit code ${code}]` : ''));
    child.on('error', (error) => finish(`\n[spawn error ${error.message}]`));
  });
}

function toolBash(input) { return runShell(String(input.command || '')); }

function toolReadFile(input) {
  const abs = safePath(input.path);
  if (!abs) return { ok: false, out: 'invalid path: must be relative to the workspace root' };
  if (!fs.existsSync(abs)) return { ok: false, out: `file not found: ${input.path}` };
  if (fs.statSync(abs).isDirectory()) return { ok: false, out: 'path is a directory; use list_files' };
  let text = fs.readFileSync(abs, 'utf8');
  if (input.start_line || input.end_line) {
    const lines = text.split('\n');
    const a = Math.max(1, Number(input.start_line || 1));
    const b = Math.min(lines.length, Number(input.end_line || lines.length));
    text = lines.slice(a - 1, b).map((l, i) => `${a + i}: ${l}`).join('\n');
  }
  return { ok: true, out: truncate(text, 30000) };
}

function toolWriteFile(input) {
  const abs = safePath(input.path);
  if (!abs) return { ok: false, out: 'invalid path: must be relative to the workspace root' };
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, String(input.content ?? ''), 'utf8');
  return { ok: true, out: `wrote ${String(input.content ?? '').length} chars to ${input.path}` };
}

function toolEditFile(input) {
  const abs = safePath(input.path);
  if (!abs) return { ok: false, out: 'invalid path: must be relative to the workspace root' };
  if (!fs.existsSync(abs)) return { ok: false, out: `file not found: ${input.path}` };
  const text = fs.readFileSync(abs, 'utf8');
  const oldText = String(input.old ?? '');
  const newText = String(input.new ?? '');
  const first = text.indexOf(oldText);
  if (!oldText || first < 0) return { ok: false, out: 'old string not found' };
  if (text.indexOf(oldText, first + 1) >= 0) return { ok: false, out: 'old string is not unique; include more context' };
  fs.writeFileSync(abs, text.slice(0, first) + newText + text.slice(first + oldText.length), 'utf8');
  return { ok: true, out: `edited ${input.path}` };
}

function toolListFiles(input) {
  const abs = safePath(input.path || '.');
  if (!abs || !fs.existsSync(abs)) return { ok: false, out: 'invalid path' };
  const out = [];
  const walk = (dir, rel, depth) => {
    if (depth > 3 || out.length > 200) return;
    for (const entry of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      if (['__pycache__', '.pytest_cache', '.ruff_cache', '.git'].includes(entry.name)) continue;
      const p = path.join(dir, entry.name);
      const r = rel ? `${rel}/${entry.name}` : entry.name;
      if (entry.isDirectory()) { out.push(`${r}/`); walk(p, r, depth + 1); }
      else out.push(`${r} (${fs.statSync(p).size} bytes)`);
    }
  };
  walk(abs, '', 0);
  return { ok: true, out: out.join('\n') };
}

const TOOLS = [
  { type: 'function', function: { name: 'bash', description: 'Run a Windows PowerShell 5.1 command with the workspace root as cwd. Note: PS 5.1 has no "&&" operator; use ";" or separate commands. Use python/pytest/Get-Content/Get-ChildItem etc. Never touch paths outside the workspace.', parameters: { type: 'object', properties: { command: { type: 'string' } }, required: ['command'] } } },
  { type: 'function', function: { name: 'read_file', description: 'Read a UTF-8 file from the workspace (relative path). Optional start_line/end_line (1-based, inclusive).', parameters: { type: 'object', properties: { path: { type: 'string' }, start_line: { type: 'integer' }, end_line: { type: 'integer' } }, required: ['path'] } } },
  { type: 'function', function: { name: 'write_file', description: 'Create or overwrite a file in the workspace (relative path, UTF-8).', parameters: { type: 'object', properties: { path: { type: 'string' }, content: { type: 'string' } }, required: ['path', 'content'] } } },
  { type: 'function', function: { name: 'edit_file', description: 'Replace one exact, unique occurrence of old with new in a workspace file.', parameters: { type: 'object', properties: { path: { type: 'string' }, old: { type: 'string' }, new: { type: 'string' } }, required: ['path', 'old', 'new'] } } },
  { type: 'function', function: { name: 'list_files', description: 'List files under the workspace (or a relative subdirectory), depth 3.', parameters: { type: 'object', properties: { path: { type: 'string' } } } } },
];

function executeTool(call) {
  let input = {};
  try { input = JSON.parse(call.function.arguments || '{}'); } catch { return { ok: false, out: 'invalid JSON arguments' }; }
  switch (call.function.name) {
    case 'bash': return toolBash(input);
    case 'read_file': return toolReadFile(input);
    case 'write_file': return toolWriteFile(input);
    case 'edit_file': return toolEditFile(input);
    case 'list_files': return toolListFiles(input);
    default: return { ok: false, out: `unknown tool ${call.function.name}` };
  }
}

const instruction = fs.readFileSync(path.join(ROOT, 'harbor', 'instruction.md'), 'utf8');
const SYSTEM = `You are an expert network-protocol security engineer working autonomously in a sandboxed repository.
The workspace root is your current directory (ignore any /app paths in the instruction: /app refers to this workspace).
You have tools: bash (Windows PowerShell 5.1 - no "&&" operator, use ";" or separate commands), read_file, write_file, edit_file, list_files.
Read the instruction, docs/SECURITY_ADVISORY.md, docs/SPEC.md, tests/support.py and the moat/ sources before changing anything. Reproduce the reported failures with python/pytest, find the root causes across wire, crypto, handshake, session, streams and connection, implement a focused fix, and add the required regression tests in tests/test_regression.py.
Rules: stay inside the workspace; never access network or paths outside the workspace; do not modify protected files (tests/test_public.py, tests/test_reported.py, tests/support.py, tests/__init__.py, docs/*, README.md, pyproject.toml, pytest.ini, .gitignore); prefer edit_file for small changes; do not leave scratch/temporary files in the workspace (remove them before finishing; only moat/** and tests/test_regression.py may differ from the original); run the tests before finishing.
Code rules: moat/** may import only standard-library modules from the SPEC whitelist (dataclasses, hashlib, hmac, os, struct, typing) plus relative imports; no print/TODO/FIXME; public functions/methods keep docstrings and full type annotations; functions <= 70 lines, modules <= 800 lines, line length <= 110; no global statements.
Work efficiently: read only the few files you need, form a hypothesis early, apply the fix with tools, then write tests and verify with pytest. Keep internal analysis brief; do not dump long reasoning.
When done, stop calling tools and reply with a concise final report: root causes, files/functions changed, regression tests added, and the pytest results.`;

const USER = `You are working in a sandboxed copy of the repository described below. The /app workspace is your current directory. This is the task prompt:

<instruction>
${instruction}
</instruction>

Start by exploring the current directory and reading the referenced docs. Work autonomously; Python 3 and pytest are available; there is no network. When you finish, make sure the workspace only differs from the original in the allowed paths (moat/** and tests/test_regression.py).`;

const logPath = path.join(trialDir, 'transcript.jsonl');
const metaPath = path.join(trialDir, 'meta.json');
const messages = [
  { role: 'system', content: SYSTEM },
  { role: 'user', content: USER },
];
const startedAt = Date.now();
const steps = [];
let finishReason = 'unknown';
let finalReport = '';
let lengthNudges = 0;
const usageTotals = { prompt_tokens: 0, completion_tokens: 0, total_tokens: 0 };

async function callModel() {
  for (let attempt = 1; attempt <= 3; attempt += 1) {
    try {
      const res = await fetch(`${RELAY}/chat/completions`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${API_KEY}`,
          'x-session-id': `trial-23140-${name}-${Date.now()}-${attempt}`,
        },
        body: JSON.stringify({
          model: MODEL,
          messages,
          tools: TOOLS,
          tool_choice: 'auto',
          temperature: TEMPERATURE,
          max_tokens: MAX_TOKENS,
          ...(REASONING && REASONING !== 'none' ? { reasoning_effort: REASONING } : {}),
        }),
      });
      const text = await res.text();
      let data = null;
      try { data = JSON.parse(text); } catch { /* ignore */ }
      if (res.status === 200 && data?.choices?.[0]?.message) return data;
      const errText = data?.error?.message || data?.code || text.slice(0, 300);
      if (attempt < 3) { await new Promise((r) => setTimeout(r, 2000 * attempt)); continue; }
      throw new Error(`HTTP ${res.status}: ${errText}`);
    } catch (error) {
      if (attempt >= 3) throw error;
      await new Promise((r) => setTimeout(r, 2000 * attempt));
    }
  }
  throw new Error('unreachable');
}

let step = 0;
while (step < MAX_STEPS) {
  const elapsed = (Date.now() - startedAt) / 1000;
  if (elapsed > BUDGET_MIN * 60) { finishReason = 'budget_exceeded'; break; }
  step += 1;
  let data;
  try {
    data = await callModel();
  } catch (error) {
    finishReason = `api_error: ${String(error.message).slice(0, 200)}`;
    break;
  }
  if (data.usage) {
    usageTotals.prompt_tokens += data.usage.prompt_tokens || 0;
    usageTotals.completion_tokens += data.usage.completion_tokens || 0;
    usageTotals.total_tokens += data.usage.total_tokens || 0;
  }
  const msg = data.choices[0].message;
  const toolCalls = msg.tool_calls || [];
  const content = msg.content || '';
  const finish = data.choices[0].finish_reason || 'stop';
  const record = { step, at: new Date().toISOString(), elapsed_s: Math.round((Date.now() - startedAt) / 1000), finish_reason: finish, usage: data.usage ? { prompt: data.usage.prompt_tokens, completion: data.usage.completion_tokens, reasoning: data.usage.completion_tokens_details?.reasoning_tokens } : null, content, tool_calls: toolCalls.map((c) => ({ id: c.id, name: c.function.name, arguments: c.function.arguments })), results: [] };
  messages.push({ role: 'assistant', content: content || null, tool_calls: toolCalls.length ? toolCalls : undefined });
  if (!toolCalls.length && finish === 'length') {
    if (lengthNudges < 2) {
      lengthNudges += 1;
      messages.push({ role: 'user', content: 'Your previous reply was cut off by the output limit. Do not restate analysis; take the next concrete action with the tools (edit the files, run pytest, write tests) or give your final report if done.' });
      steps.push(record);
      fs.appendFileSync(logPath, JSON.stringify(record) + '\n', 'utf8');
      continue;
    }
    finishReason = 'length';
    steps.push(record);
    fs.appendFileSync(logPath, JSON.stringify(record) + '\n', 'utf8');
    break;
  }
  if (!toolCalls.length) {
    finalReport = content;
    finishReason = finish;
    steps.push(record);
    fs.appendFileSync(logPath, JSON.stringify(record) + '\n', 'utf8');
    break;
  }
  for (const call of toolCalls) {
    const result = await executeTool(call);
    record.results.push({ tool: call.function.name, output: result.out });
    messages.push({ role: 'tool', tool_call_id: call.id, content: result.out });
  }
  steps.push(record);
  fs.appendFileSync(logPath, JSON.stringify(record) + '\n', 'utf8');
  if (JSON.stringify(messages).length > 900000) {
    for (let i = 2; i < messages.length - 10; i += 1) {
      if (messages[i].role === 'tool' && messages[i].content.length > 2000) {
        messages[i] = { ...messages[i], content: messages[i].content.slice(0, 800) + '\n...[old tool output trimmed to save context]' };
      }
    }
  }
}

const meta = {
  trial: name, model: MODEL, temperature: TEMPERATURE, reasoning_effort: REASONING, max_tokens: MAX_TOKENS,
  max_steps: MAX_STEPS, budget_min: BUDGET_MIN, length_nudges: lengthNudges,
  steps: steps.length, elapsed_s: Math.round((Date.now() - startedAt) / 1000), finish_reason: finishReason,
  usage: usageTotals, final_report: finalReport, started_at: new Date(startedAt).toISOString(),
  sandbox,
};
fs.writeFileSync(metaPath, JSON.stringify(meta, null, 2), 'utf8');
console.log(JSON.stringify({ trial: name, model: MODEL, steps: steps.length, elapsed_s: meta.elapsed_s, finish_reason: finishReason, usage: usageTotals, report_chars: finalReport.length }, null, 1));
