import * as esbuild from "esbuild";
import { copyFile, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import zlib from "node:zlib";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const dist = path.join(root, "dist");

await rm(dist, { recursive: true, force: true });
await esbuild.build({
  entryPoints: {
    "background/service-worker": path.join(root, "src/background/service-worker.ts"),
    "popup/popup": path.join(root, "src/popup/popup.ts"),
  },
  bundle: true,
  outdir: dist,
  format: "esm",
  platform: "browser",
  target: "es2022",
  minify: false,
  sourcemap: false,
  legalComments: "none",
});

await copyFile(path.join(root, "manifest.json"), path.join(dist, "manifest.json"));
await mkdir(path.join(dist, "popup"), { recursive: true });
await copyFile(path.join(root, "src/popup/index.html"), path.join(dist, "popup/index.html"));
await copyFile(path.join(root, "src/popup/popup.css"), path.join(dist, "popup/popup.css"));

await mkdir(path.join(dist, "icons"), { recursive: true });
for (const size of [16, 32, 48, 128]) {
  await writeFile(path.join(dist, "icons", `${size}.png`), lensPng(size));
}

const worker = await readFile(path.join(dist, "background/service-worker.js"), "utf8");
const forbidden = ["document.cookie", "localStorage", "sessionStorage", "chrome.cookies", "chrome.storage.local", "__name("];
for (const token of forbidden) {
  if (worker.includes(token)) {
    throw new Error(`Service worker bundle contains ${token}`);
  }
}
if (!worker.includes("chrome.storage.session")) {
  throw new Error("Service worker bundle is missing session token storage");
}
if (!worker.includes("TRUSTED_CONTEXTS")) {
  throw new Error("Service worker bundle does not restrict session storage to trusted contexts");
}
const { API_ORIGIN, assertApiOrigin } = await loadOriginPolicy();
assertApiOrigin(API_ORIGIN);
const manifest = JSON.parse(await readFile(path.join(dist, "manifest.json"), "utf8"));
if (JSON.stringify(manifest.host_permissions) !== JSON.stringify([`${API_ORIGIN}/*`])) {
  throw new Error("manifest host_permissions must be exactly the configured API origin");
}
if (!worker.includes(API_ORIGIN) || worker.includes("http://localhost:8000") || worker.includes("<all_urls>")) {
  throw new Error("Service worker bundle is not limited to the configured API origin");
}
if (!worker.includes("getEntriesByType")) {
  throw new Error("Service worker bundle is missing the page probe");
}
assertProbeIsSelfContained(worker);

async function loadOriginPolicy() {
  const built = await esbuild.build({
    entryPoints: [path.join(root, "src/shared/api-origin.ts")],
    bundle: true,
    format: "esm",
    platform: "node",
    target: "es2022",
    write: false,
  });
  const source = built.outputFiles[0].text;
  return import(`data:text/javascript,${encodeURIComponent(source)}`);
}

function assertProbeIsSelfContained(workerSource) {
  const probe = extractFunction(workerSource, "probePageMetadata");
  const sandbox = {
    performance: {
      getEntriesByType: () => [{ name: "https://cdn.example/a.js" }, { name: "" }],
    },
    document: { title: "Fixture" },
    location: { href: "https://example.com/page", origin: "https://example.com" },
  };
  const result = vm.runInNewContext(`${probe}\nprobePageMetadata()`, sandbox);
  if (!result || result.resourceUrls?.[0] !== "https://cdn.example/a.js" || result.pageOrigin !== "https://example.com") {
    throw new Error("The serialized page probe did not run on its own");
  }
}

function extractFunction(source, name) {
  const marker = `function ${name}(`;
  const start = source.indexOf(marker);
  if (start < 0) {
    throw new Error(`Bundle is missing ${name}`);
  }
  const open = source.indexOf("{", start);
  let depth = 0;
  for (let index = open; index < source.length; index += 1) {
    const character = source[index];
    if (character === "{") {
      depth += 1;
    } else if (character === "}") {
      depth -= 1;
      if (depth === 0) {
        return source.slice(start, index + 1);
      }
    }
  }
  throw new Error(`Could not isolate ${name}`);
}

function lensPng(size) {
  const raw = Buffer.alloc(size * (1 + size * 3));
  const background = [18, 52, 58];
  const ring = [26, 143, 136];
  const pupil = [232, 244, 242];
  const center = (size - 1) / 2;
  const outer = size * 0.36;
  const inner = size * 0.16;
  const pupilRadius = size * 0.07;
  for (let y = 0; y < size; y += 1) {
    const row = y * (1 + size * 3);
    raw[row] = 0;
    for (let x = 0; x < size; x += 1) {
      const distance = Math.hypot(x - center, y - center);
      let color = background;
      if (distance <= pupilRadius) {
        color = pupil;
      } else if (distance <= inner) {
        color = background;
      } else if (distance <= outer) {
        color = ring;
      }
      const offset = row + 1 + x * 3;
      raw[offset] = color[0];
      raw[offset + 1] = color[1];
      raw[offset + 2] = color[2];
    }
  }

  const header = Buffer.alloc(13);
  header.writeUInt32BE(size, 0);
  header.writeUInt32BE(size, 4);
  header[8] = 8;
  header[9] = 2;
  const compressed = zlib.deflateSync(raw);
  return Buffer.concat([
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
    chunk("IHDR", header),
    chunk("IDAT", compressed),
    chunk("IEND", Buffer.alloc(0)),
  ]);
}

function chunk(type, data) {
  const length = Buffer.alloc(4);
  length.writeUInt32BE(data.length, 0);
  const typeBuffer = Buffer.from(type);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(Buffer.concat([typeBuffer, data])) >>> 0, 0);
  return Buffer.concat([length, typeBuffer, data, crc]);
}

function crc32(buffer) {
  let crc = ~0;
  for (const byte of buffer) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit += 1) {
      crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
    }
  }
  return ~crc;
}
