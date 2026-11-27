// Bridge C coverage harness. Loaded via `node -r` BEFORE Juice Shop's own code, so the
// target source is never modified. Uses Node's built-in in-process inspector (no external
// deps, no open --inspect port) to drive V8 precise coverage, and exposes a tiny HTTP
// control server so the worker can do: /start (reset) -> probe the app -> /delta (files).
const inspector = require('inspector');
const http = require('http');

const session = new inspector.Session();
session.connect();
const scriptUrl = {}; // scriptId -> file url, from Debugger.scriptParsed
session.on('Debugger.scriptParsed', (m) => { scriptUrl[m.params.scriptId] = m.params.url; });
const post = (method, params) =>
  new Promise((resolve, reject) => session.post(method, params || {}, (e, r) => (e ? reject(e) : resolve(r))));

(async () => {
  await post('Debugger.enable');
  await post('Profiler.enable');
  // callCount + detailed, so takePreciseCoverage returns per-function counts AND resets
  // the counters each call -> each /delta reflects only what ran since the last /start.
  await post('Profiler.startPreciseCoverage', { callCount: true, detailed: true });

  http.createServer(async (req, res) => {
    try {
      if (req.url === '/start') {
        await post('Profiler.takePreciseCoverage'); // consume -> reset baseline
        res.end('{"ok":true}');
        return;
      }
      if (req.url === '/delta') {
        const cov = await post('Profiler.takePreciseCoverage');
        const files = [];
        for (const s of cov.result) {
          const url = scriptUrl[s.scriptId] || s.url || '';
          const ran = s.functions.some((f) => f.ranges.some((r) => r.count > 0));
          if (ran && url) files.push(url);
        }
        res.end(JSON.stringify({ files }));
        return;
      }
      res.statusCode = 404;
      res.end('{}');
    } catch (e) {
      res.statusCode = 500;
      res.end(JSON.stringify({ error: String(e) }));
    }
  }).listen(9300, () => console.log('coverage control on 9300'));
})().catch((e) => { console.error('coverage preload failed:', e); });
