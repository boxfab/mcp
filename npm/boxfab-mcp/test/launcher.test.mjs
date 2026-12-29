import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  PLATFORM_TARGETS,
  ensureBinary,
  parseSha256Sums,
  resolvePlatformTarget,
  verifySha256,
} from "../lib/launcher.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkgRoot = path.resolve(__dirname, "..");

test("package.json exposes @boxfab/mcp with boxfab-mcp bin and MIT license", () => {
  const pkg = JSON.parse(readFileSync(path.join(pkgRoot, "package.json"), "utf8"));
  assert.equal(pkg.name, "@boxfab/mcp");
  assert.equal(pkg.license, "MIT");
  assert.equal(pkg.bin["boxfab-mcp"], "bin/boxfab-mcp.mjs");
});

test("resolvePlatformTarget supports all 5 targets and rejects unknown platforms", () => {
  for (const key of ["linux-x64", "linux-arm64", "darwin-arm64", "darwin-x64", "win32-x64"]) {
    const [platform, arch] = key.split("-");
    const target = resolvePlatformTarget(platform, arch);
    assert.equal(target.key, key);
    assert.ok(target.asset.includes(key));
  }
  assert.equal(Object.keys(PLATFORM_TARGETS).length, 5);
  assert.throws(() => resolvePlatformTarget("freebsd", "riscv64"), /Unsupported platform/);
});

test("parseSha256Sums and verifySha256 enforce checksum integrity", () => {
  const data = Buffer.from("boxfab-binary-bytes");
  const digest = createHash("sha256").update(data).digest("hex");
  const sums = parseSha256Sums(
    `# comment\n${digest}  boxfab-mcp-linux-x64.tar.gz\n${"0".repeat(64)} *boxfab-mcp-darwin-arm64.tar.gz\n`,
  );
  assert.equal(sums.get("boxfab-mcp-linux-x64.tar.gz"), digest);
  assert.equal(sums.get("boxfab-mcp-darwin-arm64.tar.gz"), "0".repeat(64));
  assert.equal(verifySha256(data, digest, "boxfab-mcp-linux-x64.tar.gz"), digest);
  assert.throws(
    () => verifySha256(data, "f".repeat(64), "boxfab-mcp-linux-x64.tar.gz"),
    /checksum mismatch/i,
  );
});

test("ensureBinary downloads, verifies SHA-256, extracts, caches, and rejects tampered archives", async () => {
  if (process.platform === "win32") {
    return;
  }

  const tmpDir = mkdtempSync(path.join(os.tmpdir(), "boxfab-mcp-npm-test-"));
  try {
    const target = resolvePlatformTarget(process.platform, process.arch);
    const stagingDir = path.join(tmpDir, "stage");
    const cacheDir = path.join(tmpDir, "cache");
    const binPath = path.join(stagingDir, target.binName);
    execFileSync("mkdir", ["-p", stagingDir]);
    writeFileSync(binPath, "#!/bin/sh\necho '{\"ok\":true}'\n", "utf8");
    chmodSync(binPath, 0o755);

    const archivePath = path.join(tmpDir, target.asset);
    execFileSync("tar", ["-C", stagingDir, "-czf", archivePath, target.binName]);
    const archiveBytes = readFileSync(archivePath);
    const validSha = createHash("sha256").update(archiveBytes).digest("hex");

    let archiveHits = 0;
    let serveTampered = false;
    const server = http.createServer((req, res) => {
      if (req.url === "/download/v0.1.0/SHA256SUMS.txt") {
        res.writeHead(200, { "content-type": "text/plain" });
        res.end(`${validSha}  ${target.asset}\n`);
        return;
      }
      if (req.url === `/download/v0.1.0/${target.asset}`) {
        archiveHits += 1;
        res.writeHead(200, { "content-type": "application/gzip" });
        res.end(serveTampered ? Buffer.from("tampered-bytes") : archiveBytes);
        return;
      }
      res.writeHead(404);
      res.end("not found");
    });

    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const { port } = server.address();
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
      // 1. Tampered download fails SHA-256 verification and leaves no cached binary.
      serveTampered = true;
      await assert.rejects(
        () =>
          ensureBinary({
            env: {
              BOXFAB_MCP_CACHE_DIR: cacheDir,
              BOXFAB_MCP_RELEASE_BASE_URL: baseUrl,
              BOXFAB_MCP_RELEASE_TAG: "v0.1.0",
            },
            log: () => {},
          }),
        /checksum mismatch/i,
      );

      // 2. Valid download verifies, extracts, caches, and executes cleanly.
      serveTampered = false;
      const installed = await ensureBinary({
        env: {
          BOXFAB_MCP_CACHE_DIR: cacheDir,
          BOXFAB_MCP_RELEASE_BASE_URL: baseUrl,
          BOXFAB_MCP_RELEASE_TAG: "v0.1.0",
        },
        log: () => {},
      });
      const out = execFileSync(installed, [], { encoding: "utf8" }).trim();
      assert.equal(out, '{"ok":true}');
      const hitsAfterInstall = archiveHits;

      // 3. Second call hits cache with zero network requests.
      const cached = await ensureBinary({
        env: {
          BOXFAB_MCP_CACHE_DIR: cacheDir,
          BOXFAB_MCP_RELEASE_BASE_URL: baseUrl,
          BOXFAB_MCP_RELEASE_TAG: "v0.1.0",
        },
        log: () => {},
      });
      assert.equal(cached, installed);
      assert.equal(archiveHits, hitsAfterInstall);
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});
