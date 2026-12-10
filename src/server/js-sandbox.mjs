// js-sandbox.mjs — Isolated child-process sandbox for untrusted user JavaScript.
//
// Design goals (see SECURITY_AUDIT.md finding #1):
//   * Run in a SEPARATE process with NO inherited environment variables, so
//     secrets like VAULT_ENCRYPTION_KEY / PGPASSWORD / GEMINI_API_KEY are absent.
//   * No `require`, no `import`, no filesystem (`fs`), no network (`net`/`http`),
//     no `process` binding reachable from the sandboxed code.
//   * Run under `--disallow-code-generation-from-strings` so `eval` / `new Function`
//     are blocked, closing the `Object.constructor('return process')()` escape.
//   * Hard timeout enforced by the parent (SIGKILL) AND an in-context timeout.
//
// Protocol (via IPC, process.send / process.on('message')):
//   parent -> child : { code: string, input: unknown, nodes: unknown }
//   child  -> parent: { ok: true, result: <JSON-serializable> }
//                     { ok: false, error: string }

import vm from 'node:vm';
import process from 'node:process';

// `process` is imported ONLY for the IPC channel; we do not expose it to user code.
const send = (msg) => {
  if (typeof process.send === 'function') process.send(msg);
};

process.on('message', (msg) => {
  const { code, input, nodes } = msg || {};
  if (typeof code !== 'string') {
    send({ ok: false, error: 'Sandbox received no code.' });
    return;
  }

  // Muted console so logging cannot leak timing/data to the parent.
  const noop = () => {};

  // SECURITY CRITICAL: Do NOT inject host intrinsics (Object, Array, Math, JSON,
  // Date, Function, ...) into the sandbox. A fresh vm context already provides its
  // own copies of these, so injecting the host's `Object` would hand user code the
  // host `Function` constructor via `Object.constructor`, re-opening the
  // `Object.constructor('return process')()` escape. Verified empirically:
  //   * injecting host Object  -> escape succeeds (process reachable)
  //   * omitting host Object   -> all escapes blocked (EvalError), JS still works
  const sandbox = {
    input,
    $input: input,
    nodes,
    console: { log: noop, info: noop, warn: noop, error: noop },
    // NOTE: `require`, `process`, `fetch`, and any host module/object are
    // intentionally ABSENT. `globalThis` here is the fresh vm context.
    __result: undefined,
  };

  try {
    // `codeGeneration: { strings: false }` blocks `eval` / `new Function` /
    // `Object.constructor` INSIDE this context (defense in depth on top of the
    // process-level `--disallow-code-generation-from-strings` flag).
    const context = vm.createContext(sandbox, {
      codeGeneration: { strings: false, wasm: false },
    });

    // Support a named function declaration OR a bare expression/statement body.
    const fnMatch = code.match(/function\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*\(/);
    const wrapped = fnMatch
      ? `${code}\n__result = ${fnMatch[1]}(input, nodes);`
      : `__result = (function(input, nodes) {\n${code}\n})(input, nodes);`;

    const script = new vm.Script(wrapped);
    // The `timeout` option also guards against infinite loops.
    script.runInContext(context, { timeout: 2000 });

    let result = sandbox.__result;
    // Normalize to something JSON-serializable; the IPC channel uses JSON.
    if (typeof result === 'function' || typeof result === 'symbol') {
      result = String(result);
    } else if (typeof result === 'bigint') {
      result = Number(result);
    }
    // Round-trip through JSON to guarantee no host-object reference escapes.
    let serializable;
    try {
      serializable = JSON.parse(JSON.stringify(result ?? null));
    } catch {
      serializable = String(result);
    }
    send({ ok: true, result: serializable });
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    send({ ok: false, error: message });
  }
});
