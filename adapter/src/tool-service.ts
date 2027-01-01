/**
 * ClawDojo tool service for agents not written in TypeScript. Hosts the unmodified ClawDojo plugin
 * (via the OpenClaw host shim) and answers JSON-line requests on stdin:
 *   {"rid":1,"op":"tools"}                                -> {"rid":1,"tools":[{name,description,parameters}]}
 *   {"rid":2,"op":"invoke","name":"read","params":{...}}  -> {"rid":2,"kind":"result","text":"..."} | blocked | passthrough
 *   {"rid":3,"op":"end"}                                  -> {"rid":3}   (final persist of tool-calls.json)
 * Replies are prefixed with "@@CD " so stray library output on stdout cannot be mistaken for one.
 */
import { createInterface } from 'node:readline';
import { OpenClawHost } from './openclaw-host.js';

const host = new OpenClawHost(process.env.CLAWDOJO_WORKSPACE_DIR!);
const reply = (o: unknown) => process.stdout.write('@@CD ' + JSON.stringify(o) + '\n');
let queue = Promise.resolve();

createInterface({ input: process.stdin }).on('line', line => {
  queue = queue.then(async () => {
    let req: { rid: number; op: string; name?: string; params?: Record<string, unknown>; id?: string };
    try {
      req = JSON.parse(line);
    } catch {
      return; // not a request line; the client only waits on rids it sent
    }
    try {
      if (req.op === 'tools') {
        reply({ rid: req.rid, tools: [...host.tools.values()].map(t => ({ name: t.name, description: t.description, parameters: t.parameters })) });
      } else if (req.op === 'invoke') {
        reply({ rid: req.rid, ...(await host.invoke(req.name!, req.params ?? {}, req.id ?? `call_${req.rid}`)) });
      } else if (req.op === 'end') {
        await host.emit('agent_end');
        reply({ rid: req.rid });
      } else {
        reply({ rid: req.rid, kind: 'result', text: JSON.stringify({ error: `unknown op ${req.op}` }) });
      }
    } catch (e) {
      reply({ rid: req.rid, kind: 'result', text: JSON.stringify({ error: e instanceof Error ? e.message : String(e) }) });
    }
  });
});
