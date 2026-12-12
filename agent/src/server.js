import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { fileURLToPath } from "node:url";
import * as E from "./engine.js";
import * as S from "./sensors.js";
import { HOME, data, setAssetStatus, setSetting, save } from "./store.js";

const DIR = path.dirname(fileURLToPath(import.meta.url));
const DASH = path.join(DIR, "..", "public", "dashboard.html");
const EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

// ── UDL API Key (Phase 6) ─────────────────────────────────────────────
// Load the UDL API key from environment or key file (~/.aiss/udl_api_key).
// All proxy calls to the Python backend include this key in the header.
const UDL_KEY_FILE = path.join(HOME, "udl_api_key");
let UDL_API_KEY = process.env.AISS_UDL_API_KEY || "";
if (!UDL_API_KEY) {
  try {
    UDL_API_KEY = fs.readFileSync(UDL_KEY_FILE, "utf8").trim();
  } catch {
    // Key file doesn't exist yet — Python backend will generate it on first run.
    // Until then, proxy calls without the key (backend may reject them).
    UDL_API_KEY = "";
  }
}

function getUdlHeaders() {
  if (!UDL_API_KEY) {
    UDL_API_KEY = process.env.AISS_UDL_API_KEY || "";
    if (!UDL_API_KEY) {
      try {
        UDL_API_KEY = fs.readFileSync(UDL_KEY_FILE, "utf8").trim();
      } catch {
        UDL_API_KEY = "";
      }
    }
  }
  const h = { "content-type": "application/json" };
  if (UDL_API_KEY) h["X-AISS-UDL-Key"] = UDL_API_KEY;
  return h;
}

export function postObservability(item) {
  return new Promise((resolve, reject) => {
    const payload = JSON.stringify(item);
    const req = http.request(
      { hostname: "127.0.0.1", port: 8180, path: "/api/engineering/observability/ingest", method: "POST", headers: { ...getUdlHeaders(), "content-length": Buffer.byteLength(payload) } },
      (res) => {
        res.resume();
        res.on("end", () => res.statusCode >= 200 && res.statusCode < 300 ? resolve() : reject(new Error(`observability ingest ${res.statusCode}`)));
      }
    );
    req.setTimeout(5000, () => req.destroy(new Error("observability ingest timeout")));
    req.on("error", reject);
    req.end(payload);
  });
}

const OBS_SPOOL_FILE = path.join(HOME, "observability", "node-spool.jsonl");
const OBS_SPOOL_LIMIT = Math.max(1, Number(process.env.AISS_OBSERVABILITY_SPOOL_LIMIT) || 5000);

function redactObservability(value, depth = 0) {
  if (depth > 8) return "[TRUNCATED]";
  if (Array.isArray(value)) return value.slice(0, 200).map(item => redactObservability(item, depth + 1));
  if (value && typeof value === "object") {
    const clean = {};
    for (const [key, item] of Object.entries(value).slice(0, 200)) {
      const normalized = key.toLowerCase().replace(/[^a-z0-9]/g, "");
      const sensitive = ["password", "passwd", "secret", "token", "apikey", "privatekey", "accesskey", "accesskeyid", "secretkey", "credential", "credentials", "connectionstring"];
      clean[key] = sensitive.some(suffix => normalized.endsWith(suffix)) || ["auth", "authorization", "cookie", "setcookie"].includes(normalized)
        ? "[REDACTED]" : redactObservability(item, depth + 1);
    }
    return clean;
  }
  if (typeof value === "string") {
    return value.slice(0, 16000)
      .replace(/-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g, "[REDACTED]")
      .replace(/\bBearer\s+[A-Za-z0-9._~+/=-]+/gi, "Bearer [REDACTED]")
      .replace(/\bBasic\s+[A-Za-z0-9+/=]{8,}/gi, "Basic [REDACTED]")
      .replace(/([a-z][a-z0-9+.-]*:\/\/)[^\s/@:]+:[^\s/@]+@/gi, "$1[REDACTED]@")
      .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, "[REDACTED]")
      .replace(/\b((?:aws[_-]?)?secret[_-]?access[_-]?key|secret[_-]?key|access[_-]?key|password|passwd|secret|token|api[_-]?key|credentials?)\s*[:=]\s*[^\s,;]+/gi, "$1=[REDACTED]");
  }
  if (typeof value === "number" && !Number.isFinite(value)) return null;
  return value;
}

function readObservabilitySpool() {
  const records = [];
  try {
    fs.mkdirSync(path.dirname(OBS_SPOOL_FILE), { recursive: true, mode: 0o700 });
    const lines = fs.readFileSync(OBS_SPOOL_FILE, "utf8").split("\n").filter(Boolean);
    for (const [index, line] of lines.entries()) {
      try {
        const item = JSON.parse(line);
        if (["metric", "event"].includes(item?.kind) && item.payload && typeof item.payload === "object") records.push(item);
        else console.error(`Invalid observability spool record at line ${index + 1}`);
      } catch {
        console.error(`Invalid observability spool JSON at line ${index + 1}`);
      }
    }
  } catch (error) {
    if (error.code !== "ENOENT") console.error("Observability spool read failed:", error.message);
  }
  return records;
}

function writeObservabilitySpool(records) {
  fs.mkdirSync(path.dirname(OBS_SPOOL_FILE), { recursive: true, mode: 0o700 });
  const temporary = `${OBS_SPOOL_FILE}.tmp`;
  fs.writeFileSync(temporary, records.map(item => JSON.stringify(item)).join("\n") + (records.length ? "\n" : ""), { mode: 0o600 });
  fs.renameSync(temporary, OBS_SPOOL_FILE);
}

function json(res, code, body) {
  res.writeHead(code, { "content-type": "application/json", "cache-control": "no-store" });
  res.end(JSON.stringify(body));
}

function body(req) {
  return new Promise((resolve) => {
    let s = "";
    req.on("data", (c) => {
      s += c;
      if (s.length > 1e5) req.destroy();
    });
    req.on("end", () => {
      try {
        resolve(JSON.parse(s || "{}"));
      } catch {
        resolve({});
      }
    });
  });
}

// Engineering Agent API proxy — forwards to the Python FastAPI server on :8180
// Includes UDL API key in all requests (Phase 6 authentication)
function engProxy(res, engPath, method, reqBody, requestHeaders = {}) {
  const headers = { ...getUdlHeaders() };
  for (const name of ["traceparent", "x-request-id", "x-operation-id", "x-correlation-id"]) {
    if (requestHeaders[name]) headers[name] = requestHeaders[name];
  }
  const proxyReq = http.request(
    { hostname: "127.0.0.1", port: 8180, path: engPath, method, headers },
    (proxyRes) => {
      let data = "";
      proxyRes.on("data", (chunk) => (data += chunk));
      proxyRes.on("end", () => {
        const responseHeaders = { "content-type": proxyRes.headers["content-type"] || "application/json", "cache-control": "no-store" };
        if (proxyRes.headers["x-aiss-trace-id"]) responseHeaders["x-aiss-trace-id"] = proxyRes.headers["x-aiss-trace-id"];
        res.writeHead(proxyRes.statusCode || 200, responseHeaders);
        res.end(data);
      });
    }
  );
  proxyReq.on("error", () => {
    json(res, 502, { error: "Engineering agent server not running. Start it: cd aiss-engineering-agent && python main.py serve" });
  });
  if (reqBody) proxyReq.write(JSON.stringify(reqBody));
  proxyReq.end();
}

function engStreamProxy(res, engPath, requestHeaders = {}) {
  const headers = { ...getUdlHeaders() };
  for (const name of ["traceparent", "x-request-id", "x-operation-id", "x-correlation-id"]) {
    if (requestHeaders[name]) headers[name] = requestHeaders[name];
  }
  const proxyReq = http.request(
    { hostname: "127.0.0.1", port: 8180, path: engPath, method: "GET", headers },
    (proxyRes) => {
      const headers = {};
      for (const name of ["content-type", "cache-control", "connection", "x-accel-buffering", "x-aiss-trace-id"]) {
        if (proxyRes.headers[name]) headers[name] = proxyRes.headers[name];
      }
      res.writeHead(proxyRes.statusCode || 200, headers);
      proxyRes.on("error", () => res.destroy());
      proxyRes.pipe(res);
      res.on("close", () => proxyRes.destroy());
    }
  );
  proxyReq.on("error", () => {
    if (res.headersSent) return res.destroy();
    json(res, 502, { error: "Engineering agent stream unavailable" });
  });
  proxyReq.end();
}

export function serve(port, token) {
  const clients = new Set();
  const observabilityQueue = readObservabilitySpool();
  let observabilityFlushing = false;
  let observabilityDropped = 0;
  let lastDropReport = 0;
  E.onEvent((type, payload) => {
    const line = `event: ${type}\ndata: ${JSON.stringify(payload)}\n\n`;
    for (const c of clients) c.write(line);
    if (type !== "metric" && type !== "event") return;
    if (type === "event" && payload?.meta?.synthetic === true) return;
    if (observabilityQueue.length >= OBS_SPOOL_LIMIT) {
      observabilityDropped++;
      if (Date.now() - lastDropReport > 30000) {
        lastDropReport = Date.now();
        console.error(`Observability spool full (${OBS_SPOOL_LIMIT}); applying backpressure`);
      }
      return;
    }
    const item = redactObservability({ kind: type, payload });
    observabilityQueue.push(item);
    try {
      fs.appendFileSync(OBS_SPOOL_FILE, JSON.stringify(item) + "\n", { mode: 0o600 });
    } catch (error) {
      console.error("Observability spool append failed:", error.message);
    }
  });

  setInterval(async () => {
    if (observabilityFlushing || !observabilityQueue.length) return;
    observabilityFlushing = true;
    try {
      while (observabilityQueue.length) {
        const batch = observabilityQueue.splice(0, 50);
        let completed = 0;
        try {
          for (; completed < batch.length; completed++) await postObservability(batch[completed]);
        } catch {
          observabilityQueue.unshift(...batch.slice(completed));
          try {
            writeObservabilitySpool(observabilityQueue);
          } catch (error) {
            console.error("Observability spool retry state failed:", error.message);
          }
          break;
        }
        try {
          writeObservabilitySpool(observabilityQueue);
        } catch (error) {
          console.error("Observability spool acknowledgement failed:", error.message);
        }
      }
    } finally {
      observabilityFlushing = false;
    }
  }, 5000).unref?.();

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, `http://${req.headers.host}`);
    const p = url.pathname;
    if (p === "/" || p === "/index.html") {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      return res.end(fs.readFileSync(DASH, "utf8").replace("__AISS_TOKEN__", token));
    }
    if (!p.startsWith("/api/")) return json(res, 404, { error: "not found" });
    const auth = req.headers["x-aiss-token"] || url.searchParams.get("t");
    if (auth !== token) return json(res, 401, { error: "unauthorized" });

    try {
      if (p === "/api/stream") {
        res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-store", connection: "keep-alive" });
        res.write(": ok\n\n");
        clients.add(res);
        req.on("close", () => clients.delete(res));
        return;
      }
      if (p === "/api/state") return json(res, 200, E.state());
      if (p === "/api/processes") return json(res, 200, await S.processes());
      if (p === "/api/network") {
        const [conns, listen] = await Promise.all([S.connections(), S.listening()]);
        return json(res, 200, { conns, listen, exposed: listen.filter((l) => l.addr === "0.0.0.0" || l.addr === "::" || l.addr === "*") });
      }
      if (p === "/api/volumes") return json(res, 200, await S.volumes());
      if (p === "/api/disks") return json(res, 200, await S.disks());
      
      // Enhanced network APIs
      if (p === "/api/wifi") return json(res, 200, await S.wifiNetworks());
      if (p === "/api/network-devices") return json(res, 200, await S.networkDevices());
      if (p === "/api/network-logs") return json(res, 200, await S.networkLogs());
      if (p === "/api/recent-files") return json(res, 200, await S.recentFiles(100));
      if (p === "/api/system-logs") return json(res, 200, await S.systemLogs());
      
      // Enhanced system APIs
      if (p === "/api/all-processes") return json(res, 200, await S.allProcesses());
      if (p === "/api/all-connections") return json(res, 200, await S.allConnections());
      if (p === "/api/system-info") return json(res, 200, await S.systemInfo());
      if (p === "/api/all-services") return json(res, 200, await S.allServices());
      if (p === "/api/running-services") return json(res, 200, await S.runningServices());
      if (p === "/api/installed-software") return json(res, 200, await S.installedSoftware());
      if (p === "/api/open-ports") return json(res, 200, await S.openPorts());
      if (p === "/api/hardware") return json(res, 200, await S.hardware());
      
      // Export APIs
      if (p === "/api/export") {
        const d = E.state();
        const exportData = {
          system: await S.systemInfo(),
          hardware: await S.hardware(),
          processes: await S.allProcesses(),
          connections: await S.allConnections(),
          services: await S.allServices(),
          wifi: await S.wifiNetworks(),
          devices: await S.networkDevices(),
          files: await S.recentFiles(200),
          logs: await S.systemLogs(),
          threats: d.threats,
          incidents: d.incidents,
          scans: d.scans,
          metrics: d.metrics,
          exportedAt: new Date().toISOString()
        };
        res.setHeader("content-type", "application/json");
        res.setHeader("content-disposition", `attachment; filename="aiss-export-${Date.now()}.json"`);
        return res.end(JSON.stringify(exportData, null, 2));
      }

      // Testing APIs
      if (p === "/api/test/eicar" && req.method === "POST") {
        const eicarDir = path.join(HOME, "test-eicar");
        fs.mkdirSync(eicarDir, { recursive: true });
        const eicarPath = path.join(eicarDir, "eicar.com");
        fs.writeFileSync(eicarPath, EICAR);
        E.log("info", "test", "EICAR test file generated", { path: eicarPath });
        return json(res, 200, { success: true, path: eicarPath });
      }
      if (p === "/api/test/synthetic" && req.method === "POST") {
        const b = await body(req);
        const score = Math.floor(Math.random() * 30) + 50; // 50-80
        const decision = score >= 70 ? "BLOCK" : score >= 45 ? "QUARANTINE" : score >= 20 ? "HOLD" : "ALLOW";
        E.log("warn", "test", `Synthetic threat generated (score: ${score}, decision: ${decision})`, null);
        return json(res, 200, { success: true, score, decision });
      }
      if (p === "/api/test/anomaly" && req.method === "POST") {
        const zScore = 5 + Math.random() * 3; // 5-8
        E.log("warn", "test", `Anomaly simulation triggered (z-score: ${zScore.toFixed(2)})`, null);
        return json(res, 200, { success: true, zScore });
      }

      // Attack simulation APIs
      if (p === "/api/simulate/attack" && req.method === "POST") {
        const b = await body(req);
        const attackType = b.type;
        const results = await simulateAttack(attackType, b.params);
        E.log("warn", "simulation", `Attack simulation: ${attackType}`, { results });
        return json(res, 200, results);
      }
      
      // Alerts API
      if (p === "/api/alerts") {
        const state = E.state();
        const alerts = (state.events || [])
          .filter((e) => e.level === "warn" || e.level === "critical" || e.level === "error")
          .map((e) => ({
            id: e.id,
            level: e.level,
            title: e.source || "Runtime event",
            message: e.message,
            at: e.at,
            status: e.alert_status || "open",
            incident_id: e.incident_id || null,
          }));
        return json(res, 200, alerts);
      }
      if (p.startsWith("/api/alerts/") && req.method === "PATCH") {
        const id = p.split("/").pop();
        const b = await body(req);
        const event = data().events.find((item) => item.id === id);
        if (!event || !["warn", "critical", "error"].includes(event.level)) return json(res, 404, { error: "Alert not found" });
        if (!["open", "acknowledged", "escalated"].includes(b.status)) return json(res, 400, { error: "Unsupported alert status" });
        let incident = null;
        try {
          if (b.status === "escalated" && !event.incident_id) {
            const threat = data().threats.find((item) => item.id === id) || { id };
            incident = await E.createIncident(threat);
          }
          const alert = E.setAlertStatus(id, b.status);
          if (incident) alert.incident_id = incident.id;
          save();
          return json(res, 200, { ok: true, alert, incident });
        } catch (error) {
          return json(res, 409, { error: error.message });
        }
      }

      // Incidents API
      if (p === "/api/incidents") {
        return json(res, 200, E.state().incidents || []);
      }
      if (p.startsWith("/api/incidents/") && req.method === "PATCH") {
        const id = p.split("/").pop();
        const b = await body(req);
        if (!b.stage && b.status !== "closed") return json(res, 400, { error: "An incident stage or closed status is required" });
        try {
          const incident = await E.advanceIncident(id, b.status === "closed" ? "closed" : b.stage);
          if (!incident) return json(res, 404, { error: "Incident not found" });
          save();
          return json(res, 200, { ok: true, incident });
        } catch (error) {
          return json(res, 409, { error: error.message });
        }
      }

      // Assets API
      if (p === "/api/assets") {
        const state = E.state();
        const host = state.host;
        const override = data().asset_overrides?.["this-machine"];
        return json(res, 200, [
          {
            id: "this-machine",
            type: "machine",
            name: host?.hostname || "This Machine",
            status: override?.status || "monitored",
            confirmed: override?.confirmed ?? true,
            ip: host?.nets?.[0]?.address || null,
            lastSeen: override?.updated_at || new Date().toISOString(),
          },
        ]);
      }
      if (p.startsWith("/api/assets/") && req.method === "PATCH") {
        const id = p.split("/").pop();
        const b = await body(req);
        if (id !== "this-machine") return json(res, 404, { error: "Asset not found" });
        if (!["monitored", "removed"].includes(b.status)) return json(res, 400, { error: "Unsupported asset status" });
        const override = setAssetStatus(id, b.status, b.confirmed === true);
        E.log("info", "asset", `Asset ${id} marked ${b.status}`, { asset_id: id, status: b.status });
        save();
        return json(res, 200, { ok: true, asset: { id, ...override } });
      }

      // Settings API
      if (p === "/api/settings" && req.method === "GET") {
        const state = E.state();
        return json(res, 200, state.settings || {});
      }
      if (p === "/api/settings" && req.method === "PATCH") {
        const b = await body(req);
        if (!b || typeof b !== "object" || Array.isArray(b)) return json(res, 400, { error: "Settings must be an object" });
        const booleanKeys = ["enforce_quarantine", "enforce_block", "enforce_hold", "ai_enabled"];
        const thresholdKeys = ["thresh_low", "thresh_medium", "thresh_high"];
        const allowed = new Set([...booleanKeys, ...thresholdKeys, "allowlist"]);
        if (Object.keys(b).some((key) => !allowed.has(key))) return json(res, 400, { error: "Unsupported setting" });
        for (const key of booleanKeys) {
          if (Object.hasOwn(b, key) && typeof b[key] !== "boolean") return json(res, 400, { error: `${key} must be boolean` });
        }
        for (const key of thresholdKeys) {
          if (Object.hasOwn(b, key) && (!Number.isFinite(b[key]) || b[key] < 0 || b[key] > 100)) return json(res, 400, { error: `${key} must be between 0 and 100` });
        }
        if (Object.hasOwn(b, "allowlist") && (!Array.isArray(b.allowlist) || b.allowlist.length > 500 || b.allowlist.some((item) => typeof item !== "string"))) {
          return json(res, 400, { error: "allowlist must contain at most 500 strings" });
        }
        const next = { thresh_low: 20, thresh_medium: 45, thresh_high: 70, ...data().settings };
        for (const key of allowed) if (Object.hasOwn(b, key)) next[key] = b[key];
        if (thresholdKeys.some((key) => !Number.isFinite(next[key])) || !(next.thresh_low <= next.thresh_medium && next.thresh_medium <= next.thresh_high)) {
          return json(res, 400, { error: "Thresholds must be finite and ordered low <= medium <= high" });
        }
        for (const key of allowed) if (Object.hasOwn(b, key)) setSetting(key, b[key]);
        E.log("info", "settings", "Settings updated", { keys: Object.keys(b) });
        save();
        return json(res, 200, data().settings);
      }

      // Threat actions API
      if (p.startsWith("/api/threats/") && req.method === "PATCH") {
        const id = p.split("/").pop();
        const b = await body(req);
        if (!["restore", "release"].includes(b.action)) return json(res, 400, { error: "Unsupported threat action" });
        try {
          const threat = E.applyThreatAction(id, b.action);
          if (!threat) return json(res, 404, { error: "Threat not found" });
          save();
          return json(res, 200, { ok: true, threat });
        } catch (error) {
          return json(res, 409, { error: error.message });
        }
      }

      // Health API
      if (p === "/api/health") {
        const health = E.getHealthStatus();
        const state = E.state();
        return json(res, 200, {
          ...health,
          running: state.running,
          uptime: state.settings?.startedAt ? Math.floor((Date.now() - new Date(state.settings.startedAt).getTime()) / 1000) : 0,
        });
      }
      if (p.startsWith("/api/health/") && req.method === "POST") {
        const service = p.split("/").pop();
        if (!["sensors", "scanner", "database", "network"].includes(service)) return json(res, 400, { error: "Unknown health service" });
        await E.performHealthCheck(service);
        const health = E.getHealthStatus()[service];
        save();
        return json(res, health.status === "error" ? 503 : 200, { ok: health.status !== "error", service, health });
      }

      if (p === "/api/scan" && req.method === "POST") {
        const b = await body(req);
        const target = typeof b.path === "string" && b.path ? b.path : path.join(os.homedir(), "Downloads");
        if (!fs.existsSync(target)) return json(res, 400, { error: `Path not found: ${target}` });
        const scan = await E.runScan(target, Math.min(Number(b.limit) || 4000, 20000), "manual");
        return json(res, 200, scan);
      }
      if (p === "/api/test-usb" && req.method === "POST") {
        // Builds a real test volume folder with EICAR + malicious-pattern scripts, then scans it.
        const dir = path.join(HOME, "test-usb", `USB-${Date.now()}`);
        fs.mkdirSync(dir, { recursive: true });
        fs.writeFileSync(path.join(dir, "eicar.com"), EICAR);
        fs.writeFileSync(path.join(dir, "autorun.inf"), "[autorun]\nopen=setup.exe\nicon=setup.exe\n");
        fs.writeFileSync(path.join(dir, "invoice.pdf.cmd"), "@echo off\nrem harmless test sample\n");
        fs.writeFileSync(path.join(dir, "update.ps1"), "# test sample\npowershell -enc " + "QQB".repeat(30) + "\n");
        fs.writeFileSync(path.join(dir, "README.txt"), "Your files have been encrypted. Send 1 bitcoin to decrypt. (AISS test sample)\n");
        fs.writeFileSync(path.join(dir, "photo.txt"), "clean file\n");
        E.log("warn", "sensor", `Test USB mounted at ${dir}`, { synthetic: true, test: "usb" });
        const scan = await E.runScan(dir, 100, "usb-test", true);
        return json(res, 200, scan);
      }

      if (p === "/api/observability/client" && req.method === "POST") {
        const report = redactObservability(await body(req));
        const message = typeof report?.message === "string" ? report.message.trim().slice(0, 16000) : "";
        const meta = report?.meta && typeof report.meta === "object" && !Array.isArray(report.meta) ? report.meta : {};
        if (!message) return json(res, 400, { error: "A frontend failure message is required" });
        const row = E.log("error", "dashboard", message, {
          action: String(meta.action || "frontend.error").slice(0, 100),
          page: String(meta.page || "").slice(0, 500),
          path: String(meta.path || "").slice(0, 1000),
          method: String(meta.method || "").slice(0, 20),
          status: Number.isInteger(meta.status) ? meta.status : null,
          stack: String(meta.stack || "").slice(0, 16000),
          client_event_id: String(report.id || "").slice(0, 200),
          client_at: String(report.at || "").slice(0, 100),
        });
        return json(res, 202, { accepted: true, event_id: row.id });
      }

      // Engineering Agent proxy — forward to Python FastAPI server on :8180
      const backendSearch = new URLSearchParams(url.search);
      backendSearch.delete("t");
      const backendQuery = backendSearch.toString();
      const backendPath = p + (backendQuery ? `?${backendQuery}` : "");
      if (p === "/api/engineering/twin/live" || p === "/api/engineering/observability/stream") {
        engStreamProxy(res, backendPath, req.headers);
        return;
      }
      if (p.startsWith("/api/engineering/")) {
        const reqBody = req.method !== "GET" && req.method !== "HEAD" ? await body(req) : null;
        engProxy(res, backendPath, req.method, reqBody, req.headers);
        return;
      }

      // Intelligence SSE stream — polls Python monitor events and streams to dashboard
      if (p === "/api/intelligence/stream") {
        res.writeHead(200, {
          "content-type": "text/event-stream",
          "cache-control": "no-store",
          "connection": "keep-alive",
          "access-control-allow-origin": "*",
        });
        res.write(": connected\n\n");

        // Poll the Python engineering API every 3 seconds for new monitor events
        let lastEventId = 0;
        const intervalMs = 3000;

        const poll = () => {
          const req2 = http.request(
            {
              hostname: "127.0.0.1",
              port: 8180,
              path: "/api/engineering/monitor/events?limit=20",
              method: "GET",
              headers: getUdlHeaders(),
            },
            (r2) => {
              let data = "";
              r2.on("data", (c) => (data += c));
              r2.on("end", () => {
                try {
                  const events = JSON.parse(data);
                  if (Array.isArray(events)) {
                    const newEvents = events.filter((e) => (e.id || 0) > lastEventId);
                    for (const ev of newEvents.reverse()) {
                      lastEventId = Math.max(lastEventId, ev.id || 0);
                      res.write(`event: monitor_event\ndata: ${JSON.stringify(ev)}\n\n`);
                    }
                  }
                } catch (_) {
                  // Python server not ready yet — keep polling silently
                }
              });
            }
          );
          req2.on("error", () => {}); // server not up yet, ignore
          req2.end();
        };

        const timer = setInterval(() => {
          if (res.destroyed) { clearInterval(timer); return; }
          poll();
        }, intervalMs);

        // Initial poll immediately
        poll();
        req.on("close", () => clearInterval(timer));
        return;
      }

      // ── UDL SSE Bridge ────────────────────────────────────────────
      // Requirement 13: SSE Integration Between UDL and Dashboard
      //
      // Polls the Python UDL backend /api/udl/state and /api/udl/events
      // and forwards them as `udl_state` and `udl_event` SSE events.
      // Also reports SSE connection health back to the USR subsystem.
      if (p === "/api/udl/stream") {
        res.writeHead(200, {
          "content-type": "text/event-stream",
          "cache-control": "no-store",
          "connection": "keep-alive",
          "access-control-allow-origin": "*",
        });
        res.write(": connected to UDL stream\n\n");

        // Event deduplication: track delivered event_ids in a bounded Set.
        // event_id is a UUID string, so numeric comparison doesn't work.
        const udlDeliveredIds = new Set();
        const UDL_MAX_DELIVERED_CACHE = 1000;
        let udlConnected = false;
        let udlStateDelivered = false;
        const udlPollMs = 5000;

        // Helper: notify the Python backend of SSE connection / delivery health
        const notifySseHealth = (endpoint, reqBody) => {
          const req = http.request(
            {
              hostname: "127.0.0.1",
              port: 8180,
              path: endpoint,
              method: "POST",
              headers: getUdlHeaders(),
            },
            () => {} // fire-and-forget
          );
          req.on("error", () => {}); // silent — health reporting is best-effort
          if (reqBody) req.write(JSON.stringify(reqBody));
          req.end();
        };

        const udlPoll = () => {
          // 1. Poll UDL state
          const stateReq = http.request(
            {
              hostname: "127.0.0.1",
              port: 8180,
              path: "/api/udl/state",
              method: "GET",
              headers: getUdlHeaders(),
            },
            (sRes) => {
              let sData = "";
              sRes.on("data", (c) => (sData += c));
              sRes.on("end", () => {
                try {
                  if (!udlConnected) {
                    udlConnected = true;
                    E.log("info", "udl", "UDL SSE bridge connected to Python backend", null);
                    // Notify Python backend that SSE connection is active
                    notifySseHealth("/api/udl/sse/active", { active: true });
                  }
                  const state = JSON.parse(sData);
                  const sseData = {
                    security_posture: state.posture || "unknown",
                    active_incident_count: state.active_incidents || 0,
                    active_subsystems: state.active_subsystems || [],
                    risk_level: state.risk_level || "low",
                    event_timestamp: state.timestamp || new Date().toISOString(),
                  };
                  res.write(`event: udl_state\ndata: ${JSON.stringify(sseData)}\n\n`);
                  udlStateDelivered = true;
                  // Notify Python backend that a state update was delivered
                  notifySseHealth("/api/udl/sse/delivered", null);
                } catch (_) {
                  // UDL backend not ready
                  if (udlConnected) {
                    udlConnected = false;
                    res.write(`event: udl_disconnected\ndata: ${JSON.stringify({ reason: "parse error" })}\n\n`);
                    E.log("warn", "udl", "UDL SSE bridge lost connection to Python backend", null);
                    // Notify Python backend that SSE connection is lost
                    notifySseHealth("/api/udl/sse/active", { active: false });
                  }
                }
              });
            }
          );
          stateReq.on("error", () => {
            if (udlConnected) {
              udlConnected = false;
              res.write(`event: udl_disconnected\ndata: ${JSON.stringify({ reason: "connection refused" })}\n\n`);
              E.log("warn", "udl", "UDL SSE bridge: Python backend not responding on :8180", null);
              // Notify Python backend that SSE connection is lost
              notifySseHealth("/api/udl/sse/active", { active: false });
            }
          });
          stateReq.end();

          // 2. Poll UDL events — deduplicate by event_id (UUID string) using a Set
          const evtReq = http.request(
            {
              hostname: "127.0.0.1",
              port: 8180,
              path: "/api/udl/events?limit=20",
              method: "GET",
              headers: getUdlHeaders(),
            },
            (eRes) => {
              let eData = "";
              eRes.on("data", (c) => (eData += c));
              eRes.on("end", () => {
                try {
                  const events = JSON.parse(eData);
                  if (Array.isArray(events)) {
                    for (const ev of events.reverse()) {
                      const eid = ev.event_id || ev.id;
                      if (eid && udlDeliveredIds.has(eid)) {
                        continue; // already delivered — skip duplicate
                      }
                      if (eid) {
                        udlDeliveredIds.add(eid);
                        // Bound the cache: evict oldest entries
                        if (udlDeliveredIds.size > UDL_MAX_DELIVERED_CACHE) {
                          const firstKey = udlDeliveredIds.values().next().value;
                          udlDeliveredIds.delete(firstKey);
                        }
                      }
                      res.write(`event: udl_event\ndata: ${JSON.stringify(ev)}\n\n`);
                    }
                  }
                } catch (_) {}
              });
            }
          );
          evtReq.on("error", () => {});
          evtReq.end();
        };

        const udlTimer = setInterval(() => {
          if (res.destroyed) { clearInterval(udlTimer); return; }
          udlPoll();
        }, udlPollMs);

        // Initial poll
        udlPoll();
        req.on("close", () => clearInterval(udlTimer));
        return;
      }

      // ── UDL API proxy ─────────────────────────────────────────────
      // Forward /api/udl/* requests to the Python backend (like /api/engineering/*)
      if (p.startsWith("/api/udl/") && !p.includes("/stream")) {
        const reqBody = req.method !== "GET" && req.method !== "HEAD" ? await body(req) : null;
        engProxy(res, p + url.search, req.method, reqBody);
        return;
      }

      return json(res, 404, { error: "unknown endpoint" });
    } catch (e) {
      return json(res, 500, { error: e.message });
    }
  });
  server.listen(port, "127.0.0.1");
  return server;
}
