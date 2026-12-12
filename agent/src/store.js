// Tiny append-only JSON store — zero native dependencies.
import fs from "node:fs";
import path from "node:path";
import os from "node:os";

export const HOME = path.join(os.homedir(), ".aiss");
const FILE = path.join(HOME, "db.json");

const EMPTY = { events: [], threats: [], scans: [], metrics: [], incidents: [], settings: {}, asset_overrides: {} };
let db = { ...EMPTY };
let dirty = false;

export function load() {
  fs.mkdirSync(HOME, { recursive: true });
  try {
    db = { ...EMPTY, ...JSON.parse(fs.readFileSync(FILE, "utf8")) };
  } catch {
    db = JSON.parse(JSON.stringify(EMPTY));
  }
  return db;
}

export function data() {
  return db;
}

function trim(arr, max) {
  if (arr.length > max) arr.splice(0, arr.length - max);
}

export function push(table, row) {
  const item = { id: `${Date.now()}-${Math.random().toString(16).slice(2, 8)}`, at: new Date().toISOString(), ...row };
  db[table].push(item);
  trim(db[table], table === "metrics" ? 720 : 500);
  dirty = true;
  return item;
}

export function setSetting(k, v) {
  db.settings[k] = v;
  dirty = true;
}

export function updateRecord(table, id, changes) {
  if (!["events", "threats", "incidents"].includes(table)) throw new Error(`Unsupported mutable table: ${table}`);
  const record = (db[table] || []).find((item) => item.id === id);
  if (!record) return null;
  Object.assign(record, changes);
  dirty = true;
  return record;
}

export function setAssetStatus(id, status, confirmed = false) {
  db.asset_overrides ??= {};
  const value = { status, confirmed: Boolean(confirmed), updated_at: new Date().toISOString() };
  db.asset_overrides[id] = value;
  dirty = true;
  return value;
}

export function save() {
  if (!dirty) return;
  fs.mkdirSync(HOME, { recursive: true });
  const temporary = `${FILE}.tmp`;
  fs.writeFileSync(temporary, JSON.stringify(db));
  fs.renameSync(temporary, FILE);
  dirty = false;
}

export function verifyStore() {
  if (!fs.existsSync(FILE)) return true;
  const stored = JSON.parse(fs.readFileSync(FILE, "utf8"));
  return ["events", "threats", "scans", "metrics", "incidents"].every((key) => stored[key] === undefined || Array.isArray(stored[key]));
}

setInterval(() => save(), 4000).unref?.();
