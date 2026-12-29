import { execFileSync, spawn } from "node:child_process";
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const DEFAULT_RELEASE_BASE_URL = "https://github.com/boxfab/mcp/releases";

export const PLATFORM_TARGETS = Object.freeze({
  "linux-x64": Object.freeze({
    key: "linux-x64",
    asset: "boxfab-mcp-linux-x64.tar.gz",
    binName: "boxfab-mcp",
    archive: "tar.gz",
  }),
  "linux-arm64": Object.freeze({
    key: "linux-arm64",
    asset: "boxfab-mcp-linux-arm64.tar.gz",
    binName: "boxfab-mcp",
    archive: "tar.gz",
  }),
  "darwin-arm64": Object.freeze({
    key: "darwin-arm64",
    asset: "boxfab-mcp-darwin-arm64.tar.gz",
    binName: "boxfab-mcp",
    archive: "tar.gz",
  }),
  "darwin-x64": Object.freeze({
    key: "darwin-x64",
    asset: "boxfab-mcp-darwin-x64.tar.gz",
    binName: "boxfab-mcp",
    archive: "tar.gz",
  }),
  "win32-x64": Object.freeze({
    key: "win32-x64",
    asset: "boxfab-mcp-win32-x64.zip",
    binName: "boxfab-mcp.exe",
    archive: "zip",
  }),
});

export function readPackageVersion() {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const pkgPath = path.resolve(here, "..", "package.json");
  const pkg = JSON.parse(readFileSync(pkgPath, "utf8"));
  return String(pkg.version || "0.1.1").trim();
}

export function resolvePlatformTarget(platform = process.platform, arch = process.arch) {
  const key = `${platform}-${arch}`;
  const target = PLATFORM_TARGETS[key];
  if (!target) {
    const supported = Object.keys(PLATFORM_TARGETS).join(", ");
    throw new Error(
      `Unsupported platform '${key}'. Supported platforms: ${supported}. ` +
        `You can install from source with 'cargo install --git https://github.com/boxfab/mcp boxfab-mcp --locked'.`,
    );
  }
  return target;
}

export function resolveCacheDir(env = process.env, platform = process.platform) {
  const explicit = (env.BOXFAB_MCP_CACHE_DIR || "").trim();
  if (explicit) {
    return explicit;
  }
  if (platform === "darwin") {
    return path.join(os.homedir(), "Library", "Caches", "boxfab-mcp");
  }
  if (platform === "win32") {
    const localAppData = (env.LOCALAPPDATA || "").trim();
    return localAppData
      ? path.join(localAppData, "boxfab-mcp", "Cache")
      : path.join(os.tmpdir(), "boxfab-mcp");
  }
  const xdgCache = (env.XDG_CACHE_HOME || "").trim();
  return xdgCache
    ? path.join(xdgCache, "boxfab-mcp")
    : path.join(os.homedir(), ".cache", "boxfab-mcp");
}

export function parseSha256Sums(content) {
  const map = new Map();
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) {
      continue;
    }
    const match = /^([0-9a-fA-F]{64})\s+\*?(.+)$/.exec(line);
    if (!match) {
      continue;
    }
    const digest = match[1].toLowerCase();
    const filename = path.basename(match[2].trim());
    if (filename) {
      map.set(filename, digest);
    }
  }
  return map;
}

export function verifySha256(buffer, expectedHex, assetName) {
  if (!/^[0-9a-fA-F]{64}$/.test(expectedHex)) {
    throw new Error(`Invalid expected SHA-256 digest for ${assetName}`);
  }
  const actualHex = createHash("sha256").update(buffer).digest("hex");
  const actualBuf = Buffer.from(actualHex, "hex");
  const expectedBuf = Buffer.from(expectedHex.toLowerCase(), "hex");
  if (actualBuf.length !== expectedBuf.length || !timingSafeEqual(actualBuf, expectedBuf)) {
    throw new Error(
      `SHA-256 checksum mismatch for ${assetName}: expected ${expectedHex.toLowerCase()}, got ${actualHex}`,
    );
  }
  return actualHex;
}

function releaseDownloadBase(releaseBaseUrl, tag) {
  const base = releaseBaseUrl.replace(/\/+$/, "");
  if (tag === "latest") {
    return `${base}/latest/download`;
  }
  return `${base}/download/${encodeURIComponent(tag)}`;
}

async function fetchOrNotFound(url) {
  const response = await fetch(url, {
    redirect: "follow",
    headers: {
      "user-agent": "@boxfab/mcp-launcher",
    },
  });
  if (response.status === 404) {
    return null;
  }
  if (!response.ok) {
    throw new Error(`HTTP ${response.status} downloading ${url}`);
  }
  return response;
}

async function fetchReleaseMetadata(releaseBaseUrl, preferredTag, allowLatestFallback) {
  const primaryBase = releaseDownloadBase(releaseBaseUrl, preferredTag);
  const primarySumsUrl = `${primaryBase}/SHA256SUMS.txt`;
  const primaryResp = await fetchOrNotFound(primarySumsUrl);
  if (primaryResp) {
    return {
      tag: preferredTag,
      downloadBase: primaryBase,
      sumsText: await primaryResp.text(),
    };
  }

  if (allowLatestFallback && preferredTag !== "latest") {
    const latestBase = releaseDownloadBase(releaseBaseUrl, "latest");
    const latestSumsUrl = `${latestBase}/SHA256SUMS.txt`;
    const latestResp = await fetchOrNotFound(latestSumsUrl);
    if (latestResp) {
      return {
        tag: "latest",
        downloadBase: latestBase,
        sumsText: await latestResp.text(),
      };
    }
  }

  throw new Error(
    `Could not download SHA256SUMS.txt from ${primarySumsUrl}. Check network connectivity or set BOXFAB_MCP_BIN.`,
  );
}

function extractArchive(archivePath, extractDir, archiveType, platform = process.platform) {
  if (archiveType === "tar.gz") {
    execFileSync("tar", ["-xzf", archivePath, "-C", extractDir], { stdio: "pipe" });
    return;
  }
  if (archiveType === "zip") {
    try {
      execFileSync("tar", ["-xf", archivePath, "-C", extractDir], { stdio: "pipe" });
      return;
    } catch {
      if (platform === "win32") {
        const safeSrc = archivePath.replace(/'/g, "''");
        const safeDst = extractDir.replace(/'/g, "''");
        execFileSync(
          "powershell",
          [
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            `Expand-Archive -LiteralPath '${safeSrc}' -DestinationPath '${safeDst}' -Force`,
          ],
          { stdio: "pipe" },
        );
        return;
      }
      execFileSync("unzip", ["-o", archivePath, "-d", extractDir], { stdio: "pipe" });
      return;
    }
  }
  throw new Error(`Unsupported archive type: ${archiveType}`);
}

function hasValidCachedBinary(binPath, markerPath) {
  if (!existsSync(binPath) || !existsSync(markerPath)) {
    return false;
  }
  try {
    const stat = statSync(binPath);
    const marker = readFileSync(markerPath, "utf8").trim();
    return stat.isFile() && stat.size > 0 && /^[0-9a-f]{64}$/.test(marker);
  } catch {
    return false;
  }
}

export async function ensureBinary({
  env = process.env,
  platform = process.platform,
  arch = process.arch,
  version = readPackageVersion(),
  log = (msg) => process.stderr.write(`${msg}\n`),
} = {}) {
  const overrideBin = (env.BOXFAB_MCP_BIN || "").trim();
  if (overrideBin) {
    if (!existsSync(overrideBin)) {
      throw new Error(`BOXFAB_MCP_BIN points to a missing file: ${overrideBin}`);
    }
    return overrideBin;
  }

  const target = resolvePlatformTarget(platform, arch);
  const explicitTag = (env.BOXFAB_MCP_RELEASE_TAG || "").trim();
  const preferredTag = explicitTag || `v${version}`;
  const releaseBaseUrl = (env.BOXFAB_MCP_RELEASE_BASE_URL || DEFAULT_RELEASE_BASE_URL).trim();
  const cacheRoot = resolveCacheDir(env, platform);

  const primaryDir = path.join(cacheRoot, preferredTag, target.key);
  const primaryBin = path.join(primaryDir, target.binName);
  const primaryMarker = path.join(primaryDir, ".sha256");
  if (hasValidCachedBinary(primaryBin, primaryMarker)) {
    return primaryBin;
  }

  if (!explicitTag) {
    const latestDir = path.join(cacheRoot, "latest", target.key);
    const latestBin = path.join(latestDir, target.binName);
    const latestMarker = path.join(latestDir, ".sha256");
    if (hasValidCachedBinary(latestBin, latestMarker)) {
      return latestBin;
    }
  }

  const { tag, downloadBase, sumsText } = await fetchReleaseMetadata(
    releaseBaseUrl,
    preferredTag,
    !explicitTag,
  );
  const checksums = parseSha256Sums(sumsText);
  const expectedDigest = checksums.get(target.asset);
  if (!expectedDigest) {
    throw new Error(`SHA256SUMS.txt for release '${tag}' does not list '${target.asset}'`);
  }

  const installDir = path.join(cacheRoot, tag, target.key);
  const finalBin = path.join(installDir, target.binName);
  const markerPath = path.join(installDir, ".sha256");
  if (hasValidCachedBinary(finalBin, markerPath)) {
    const existingDigest = readFileSync(markerPath, "utf8").trim();
    if (existingDigest === expectedDigest) {
      return finalBin;
    }
  }

  mkdirSync(installDir, { recursive: true });
  const nonce = `${process.pid}-${randomBytes(4).toString("hex")}`;
  const tmpArchive = path.join(installDir, `.tmp-${nonce}-${target.asset}`);
  const tmpExtractDir = path.join(installDir, `.tmp-extract-${nonce}`);

  try {
    const assetUrl = `${downloadBase}/${target.asset}`;
    log(`[boxfab-mcp] downloading ${target.asset} (${tag})...`);
    const assetResp = await fetchOrNotFound(assetUrl);
    if (!assetResp) {
      throw new Error(`Release asset not found: ${assetUrl}`);
    }
    const bytes = Buffer.from(await assetResp.arrayBuffer());
    const verifiedHex = verifySha256(bytes, expectedDigest, target.asset);

    writeFileSync(tmpArchive, bytes);
    mkdirSync(tmpExtractDir, { recursive: true });
    extractArchive(tmpArchive, tmpExtractDir, target.archive, platform);

    const extractedBin = path.join(tmpExtractDir, target.binName);
    if (!existsSync(extractedBin)) {
      throw new Error(`Archive ${target.asset} did not contain expected binary '${target.binName}'`);
    }
    if (platform !== "win32") {
      chmodSync(extractedBin, 0o755);
    }

    try {
      renameSync(extractedBin, finalBin);
    } catch (renameErr) {
      if (!existsSync(finalBin)) {
        throw renameErr;
      }
    }
    writeFileSync(markerPath, `${verifiedHex}\n`, "utf8");
    return finalBin;
  } finally {
    rmSync(tmpArchive, { force: true });
    rmSync(tmpExtractDir, { recursive: true, force: true });
  }
}

export async function runCli(argv = process.argv.slice(2), env = process.env) {
  const binPath = await ensureBinary({ env });
  await new Promise((resolve, reject) => {
    const child = spawn(binPath, argv, {
      stdio: "inherit",
      env,
    });

    const forwardSignal = (signal) => {
      if (!child.killed) {
        child.kill(signal);
      }
    };
    const onSigInt = () => forwardSignal("SIGINT");
    const onSigTerm = () => forwardSignal("SIGTERM");
    process.on("SIGINT", onSigInt);
    process.on("SIGTERM", onSigTerm);

    const cleanupListeners = () => {
      process.off("SIGINT", onSigInt);
      process.off("SIGTERM", onSigTerm);
    };

    child.on("error", (err) => {
      cleanupListeners();
      reject(err);
    });
    child.on("exit", (code, signal) => {
      cleanupListeners();
      if (signal) {
        process.kill(process.pid, signal);
        return;
      }
      process.exitCode = code ?? 0;
      resolve();
    });
  });
}
