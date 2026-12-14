/**
 * Immutable 3-commit GitHub raw SHA pinning helper for Takoform Edge v1:
 *   Mode 1 (`--write-manifests takos-inc/<repo> <sha1>`):
 *     Writes worker-manifest.json, assets-manifest.json, schema-manifest.json referencing <sha1>.
 *   Mode 2 (`--pin-variables takos-inc/<repo> <sha2>`):
 *     Updates deploy/takoform-edge-v1/variables.tf defaults to point to the manifests at <sha2>
 *     with their exact SHA-256 digests.
 */
import { createHash } from "node:crypto";
import { readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";

const root = resolve(dirname(new URL(import.meta.url).pathname), "..");
const tfDir = join(root, "deploy", "takoform-edge-v1");
const artifactsDir = join(tfDir, "artifacts");

function sha256File(filePath: string): string {
  return createHash("sha256").update(readFileSync(filePath)).digest("hex");
}

function staticMediaTypeFor(filePath: string): string {
  if (filePath.endsWith(".mjs")) return "application/javascript+module";
  if (filePath.endsWith(".js")) return "application/javascript";
  if (filePath.endsWith(".css")) return "text/css";
  if (filePath.endsWith(".html")) return "text/html";
  if (filePath.endsWith(".svg")) return "image/svg+xml";
  if (filePath.endsWith(".sql")) return "application/sql";
  if (filePath.endsWith(".json")) return "application/json";
  return "application/octet-stream";
}

function listFilesSorted(dir: string): string[] {
  const out: string[] = [];
  const walk = (curr: string) => {
    for (const entry of readdirSync(curr).sort()) {
      const full = join(curr, entry);
      if (statSync(full).isDirectory()) walk(full);
      else out.push(full);
    }
  };
  walk(dir);
  return out;
}

function replaceVariableDefault(hcl: string, varName: string, newValue: string): string {
  const headerRe = new RegExp(`\\bvariable\\s+"${varName}"\\s*\\{`, "gu");
  const matches = [...hcl.matchAll(headerRe)];
  if (matches.length !== 1) {
    throw new Error(`Expected exactly 1 variable "${varName}" block in variables.tf, found ${matches.length}`);
  }
  const openBraceIdx = matches[0]!.index! + matches[0]![0].length - 1;
  let depth = 0;
  let closeBraceIdx = -1;
  let inString = false;
  let escaped = false;
  for (let i = openBraceIdx; i < hcl.length; i++) {
    const ch = hcl[i]!;
    if (inString) {
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') inString = true;
    else if (ch === "{") depth++;
    else if (ch === "}") {
      depth--;
      if (depth === 0) {
        closeBraceIdx = i;
        break;
      }
    }
  }
  if (closeBraceIdx === -1) {
    throw new Error(`Unclosed variable "${varName}" block in variables.tf`);
  }
  const blockBody = hcl.slice(openBraceIdx + 1, closeBraceIdx);
  const defaultRe = /^([ \t]*default[ \t]*=[ \t]*)"[^"]*"/gmu;
  const defaultMatches = [...blockBody.matchAll(defaultRe)];
  if (defaultMatches.length !== 1) {
    throw new Error(`Expected exactly 1 string default inside variable "${varName}"`);
  }
  const updatedBody = blockBody.replace(defaultRe, `$1"${newValue}"`);
  return hcl.slice(0, openBraceIdx + 1) + updatedBody + hcl.slice(closeBraceIdx);
}

const [mode, repoSlug, commitSha] = process.argv.slice(2);
if (
  !mode ||
  !repoSlug ||
  !/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/u.test(repoSlug) ||
  !commitSha ||
  !/^[0-9a-f]{40}$/u.test(commitSha)
) {
  console.error(
    "Usage:\n  bun scripts/pin-manifests.ts --write-manifests takos-inc/<repo> <40-hex-sha1>\n  bun scripts/pin-manifests.ts --pin-variables takos-inc/<repo> <40-hex-sha2>",
  );
  process.exit(1);
}

const rawBase = `https://raw.githubusercontent.com/${repoSlug}/${commitSha}/deploy/takoform-edge-v1/artifacts`;

if (mode === "--write-manifests") {
  const workerPath = join(artifactsDir, "worker", "index.mjs");
  const workerManifest = {
    entrypoint: "index.mjs",
    files: [
      {
        path: "index.mjs",
        url: `${rawBase}/worker/index.mjs`,
        sha256: sha256File(workerPath),
        mediaType: "application/javascript+module",
      },
    ],
  };
  writeFileSync(
    join(artifactsDir, "worker-manifest.json"),
    `${JSON.stringify(workerManifest, null, 2)}\n`,
  );

  const assetFiles = listFilesSorted(join(artifactsDir, "assets"));
  const assetsManifest = {
    files: assetFiles.map((abs) => {
      const rel = relative(join(artifactsDir, "assets"), abs).replace(/\\/gu, "/");
      return {
        path: rel,
        url: `${rawBase}/assets/${rel}`,
        sha256: sha256File(abs),
        mediaType: staticMediaTypeFor(rel),
      };
    }),
  };
  writeFileSync(
    join(artifactsDir, "assets-manifest.json"),
    `${JSON.stringify(assetsManifest, null, 2)}\n`,
  );

  const migrationFiles = listFilesSorted(join(artifactsDir, "migrations")).filter((p) =>
    p.endsWith(".sql"),
  );
  const schemaManifest = {
    files: migrationFiles.map((abs) => {
      const rel = relative(join(artifactsDir, "migrations"), abs).replace(/\\/gu, "/");
      return {
        path: `migrations/${rel}`,
        url: `${rawBase}/migrations/${rel}`,
        sha256: sha256File(abs),
        mediaType: "application/sql",
      };
    }),
  };
  writeFileSync(
    join(artifactsDir, "schema-manifest.json"),
    `${JSON.stringify(schemaManifest, null, 2)}\n`,
  );

  console.log(`Wrote 3 manifests pinned to ${commitSha}`);
} else if (mode === "--pin-variables") {
  const varsPath = join(tfDir, "variables.tf");
  let vars = readFileSync(varsPath, "utf8");

  const replacements: [string, string][] = [
    ["worker_manifest_url", `${rawBase}/worker-manifest.json`],
    ["worker_manifest_sha256", sha256File(join(artifactsDir, "worker-manifest.json"))],
    ["assets_manifest_url", `${rawBase}/assets-manifest.json`],
    ["assets_manifest_sha256", sha256File(join(artifactsDir, "assets-manifest.json"))],
    ["schema_manifest_url", `${rawBase}/schema-manifest.json`],
    ["schema_manifest_sha256", sha256File(join(artifactsDir, "schema-manifest.json"))],
  ];

  for (const [varName, newDefault] of replacements) {
    vars = replaceVariableDefault(vars, varName, newDefault);
  }

  writeFileSync(varsPath, vars);
  console.log(`Pinned variables.tf manifest defaults to ${commitSha}`);
} else {
  console.error(`Unknown mode: ${mode}`);
  process.exit(1);
}
