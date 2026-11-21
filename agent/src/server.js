import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { fileURLToPath } from "node:url";
import * as E from "./engine.js";
import * as S from "./sensors.js";
import { HOME } from "./store.js";

const DIR = path.dirname(fileURLToPath(import.meta.url));
const DASH = path.join(DIR, "..", "public", "dashboard.html");
const EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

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
function engProxy(res, engPath, method, reqBody) {
  const proxyReq = http.request(
    { hostname: "127.0.0.1", port: 8180, path: engPath, method, headers: { "content-type": "application/json" } },
    (proxyRes) => {
      let data = "";
      proxyRes.on("data", (chunk) => (data += chunk));
      proxyRes.on("end", () => {
        const ct = proxyRes.headers["content-type"] || "application/json";
        res.writeHead(proxyRes.statusCode || 200, { "content-type": ct, "cache-control": "no-store" });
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

export function serve(port, token) {
  const clients = new Set();
  E.onEvent((type, payload) => {
    const line = `event: ${type}\ndata: ${JSON.stringify(payload)}\n\n`;
    for (const c of clients) c.write(line);
  });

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
            title: e.kind,
            message: e.message,
            at: e.at,
            status: "open",
          }));
        return json(res, 200, alerts);
      }
      if (p.startsWith("/api/alerts/") && req.method === "PATCH") {
        const id = p.split("/").pop();
        const b = await body(req);
        // Log the alert action
        E.log("info", "alert", `Alert ${id.slice(0, 8)} marked ${b.status}`, null);
        return json(res, 200, { ok: true });
      }

      // Incidents API
      if (p === "/api/incidents") {
        const state = E.state();
        const threats = state.threats || [];
        const incidents = threats.slice(0, 10).map((t) => ({
          id: t.id,
          status: t.status === "quarantined" ? "active" : "closed",
          stage: "contain",
          at: t.at,
          timeline: [{ stage: "detect", at: t.at }],
        }));
        return json(res, 200, incidents);
      }
      if (p.startsWith("/api/incidents/") && req.method === "PATCH") {
        const id = p.split("/").pop();
        const b = await body(req);
        E.log("info", "incident", `Incident ${id.slice(0, 8)} ${b.action}`, null);
        return json(res, 200, { ok: true });
      }

      // Assets API
      if (p === "/api/assets") {
        const state = E.state();
        const host = state.host;
        return json(res, 200, [
          {
            id: "this-machine",
            type: "machine",
            name: host?.hostname || "This Machine",
            status: "monitored",
            ip: host?.nets?.[0]?.address || null,
            lastSeen: new Date().toISOString(),
          },
        ]);
      }
      if (p.startsWith("/api/assets/") && req.method === "PATCH") {
        const id = p.split("/").pop();
        const b = await body(req);
        E.log("info", "asset", `Asset ${id.slice(0, 8)} ${b.status ? `marked ${b.status}` : "removed"}`, null);
        return json(res, 200, { ok: true });
      }

      // Settings API
      if (p === "/api/settings") {
        const state = E.state();
        return json(res, 200, state.settings || {});
      }
      if (p === "/api/settings" && req.method === "PATCH") {
        const b = await body(req);
        const state = E.state();
        Object.assign(state.settings, b);
        E.log("info", "settings", "Settings updated", null);
        return json(res, 200, state.settings);
      }

      // Threat actions API
      if (p.startsWith("/api/threats/") && req.method === "PATCH") {
        const id = p.split("/").pop();
        const b = await body(req);
        E.log("info", "threat", `Threat ${id.slice(0, 8)} action: ${b.action}`, null);
        return json(res, 200, { ok: true });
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
        E.performHealthCheck(service);
        return json(res, 200, { ok: true });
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
        E.log("warn", "sensor", `Test USB mounted at ${dir}`, null);
        const scan = await E.runScan(dir, 100, "usb-test");
        return json(res, 200, scan);
      }

      // Engineering Agent proxy — forward to Python FastAPI server on :8180
      if (p.startsWith("/api/engineering/")) {
        const reqBody = req.method !== "GET" && req.method !== "HEAD" ? await body(req) : null;
        engProxy(res, p + url.search, req.method, reqBody);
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
              headers: { "content-type": "application/json" },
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
              headers: { "content-type": "application/json" },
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
              headers: { "content-type": "application/json" },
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
              headers: { "content-type": "application/json" },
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
