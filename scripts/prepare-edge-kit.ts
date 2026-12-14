import { existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

const root = resolve(dirname(new URL(import.meta.url).pathname), "..");
const edgeKitDir = join(root, "node_modules", "@takos-inc", "edge-kit");
const distEntry = join(edgeKitDir, "dist", "index.js");

if (existsSync(distEntry)) {
  process.exit(0);
}

const tsconfigPath = join(edgeKitDir, "tsconfig.build.json");
const tscBin = join(root, "node_modules", ".bin", "tsc");

if (!existsSync(tsconfigPath) || !existsSync(tscBin)) {
  console.error("Cannot prepare @takos-inc/edge-kit: run `bun install` first.");
  process.exit(1);
}

const res = Bun.spawnSync([tscBin, "-p", tsconfigPath], {
  cwd: root,
  stdout: "inherit",
  stderr: "inherit",
});

if (res.exitCode !== 0) {
  process.exit(res.exitCode ?? 1);
}
