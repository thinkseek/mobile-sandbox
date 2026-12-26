#!/usr/bin/env node
// Small zero-dependency sanity gate for the mobile feature registry.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const registryPath = path.join(root, "docs/feature-map/registry.json");
const errors = [];
let registry;

try {
  registry = JSON.parse(fs.readFileSync(registryPath, "utf8"));
} catch (err) {
  console.error(`check-registry: cannot parse docs/feature-map/registry.json: ${err.message}`);
  process.exit(1);
}

if (registry.schema_version !== 1) errors.push("schema_version must be 1");
if (!Array.isArray(registry.features) || registry.features.length === 0) {
  errors.push("features must be a non-empty array");
}

const features = Array.isArray(registry.features) ? registry.features : [];
const ids = new Set();
for (const feature of features) {
  const id = feature?.id || "<missing-id>";
  if (!feature?.id) errors.push("feature without id");
  if (ids.has(id)) errors.push(`duplicate feature id: ${id}`);
  ids.add(id);
  if (!Array.isArray(feature.files)) errors.push(`${id}: files must be an array`);
  for (const rel of Array.isArray(feature.files) ? feature.files : []) {
    if (typeof rel !== "string" || !rel) {
      errors.push(`${id}: invalid file entry ${JSON.stringify(rel)}`);
    } else if (!fs.existsSync(path.join(root, rel))) {
      errors.push(`${id}: missing registered path ${rel}`);
    }
  }
}

for (const feature of features) {
  for (const relation of feature?.relations || []) {
    if (!ids.has(relation.target)) {
      errors.push(`${feature.id}: relation targets unknown feature ${relation.target}`);
    }
  }
}

const workflowsDir = path.join(root, ".github", "workflows");
if (fs.existsSync(workflowsDir)) {
  for (const name of fs.readdirSync(workflowsDir)) {
    const rel = `.github/workflows/${name}`;
    if (!features.some((feature) => feature?.files?.includes(rel))) {
      errors.push(`${rel} must be registered in docs/feature-map/registry.json`);
    }
  }
}

if (errors.length) {
  for (const error of errors) console.error(`  ERROR: ${error}`);
  console.error(`check-registry: FAIL (${errors.length} problem(s))`);
  process.exit(1);
}

console.log(`check-registry: ok (${features.length} features; all registered paths and relations valid)`);
