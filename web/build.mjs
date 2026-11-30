// Build outputs:
//   dist/fj.js            — the DOM-free library (ESM, wasm inlined as base64)
//   dist/filejaunt.html   — the single-file example app (library + minimal DOM)
//   dist/*.sha256         — sha256 of the exact emitted bytes (`sha256sum -c`)
//
// Both artifacts carry the build identity on their first line
// (`filejaunt <version> <commit>[ dirty]`); fj.js also exports `FJ_BUILD`.
//
// The library is what filejaunt.com's app consumes; the example is the
// copy-paste reference for anyone embedding filejaunt in their own page.
import { build } from 'esbuild';
import {
  readFileSync,
  writeFileSync,
  existsSync,
  mkdirSync,
  readdirSync,
  statSync,
} from 'node:fs';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, '..');
const pkg = join(root, 'crates/fj-wasm/pkg');
const wasmFile = join(pkg, 'filejaunt_wasm_bg.wasm');
const wasmPackArgs = [
  'build',
  join(root, 'crates/fj-wasm'),
  '--target',
  'web',
  '--out-dir',
  'pkg',
  '--out-name',
  'filejaunt_wasm',
  '--',
  '--locked',
];
const wasmPackHint = `wasm-pack ${['build', 'crates/fj-wasm', ...wasmPackArgs.slice(2)].join(' ')}`;

if (!existsSync(wasmFile)) {
  console.log('wasm package missing; running wasm-pack…');
  const r = spawnSync('wasm-pack', wasmPackArgs, { cwd: root, stdio: 'inherit' });
  if (r.status !== 0) {
    console.error('wasm-pack failed');
    process.exit(1);
  }
} else if (process.env.FJ_ALLOW_STALE_WASM !== '1') {
  // The wasm is bundled as-is: one edited under crates/fj-wasm/src or
  // crates/fj-protocol/src after the last wasm-pack build would ship
  // silently as an artifact that does not match its sources.
  const wasmMtime = statSync(wasmFile).mtimeMs;
  /** Newest file below `dir`: [path, mtimeMs]. */
  const newest = (dir) =>
    readdirSync(dir, { withFileTypes: true }).reduce(
      (acc, entry) => {
        const path = join(dir, entry.name);
        const mtime = entry.isDirectory() ? newest(path)[1] : statSync(path).mtimeMs;
        return mtime > acc[1] ? [path, mtime] : acc;
      },
      [null, -Infinity],
    );
  for (const dir of ['crates/fj-wasm/src', 'crates/fj-protocol/src']) {
    const [path, mtime] = newest(join(root, dir));
    if (mtime > wasmMtime) {
      console.error(
        `error: ${path} is newer than ${wasmFile}\n` +
          '       the bundled wasm does not match the sources — rebuild it:\n' +
          `         ${wasmPackHint}\n` +
          '       (FJ_ALLOW_STALE_WASM=1 builds anyway)',
      );
      process.exit(1);
    }
  }
}

// The glue's default fetch path is never used (we always pass bytes); drop the
// import.meta.url reference so bundles stay CSP-clean (no fetch).
const glue = readFileSync(join(pkg, 'filejaunt_wasm.js'), 'utf8').replace(
  /new URL\('filejaunt_wasm_bg\.wasm', import\.meta\.url\)/,
  'undefined',
);
const wasmB64 = readFileSync(wasmFile).toString('base64');

const fjWasmPlugin = {
  name: 'fj-wasm',
  setup(builder) {
    builder.onResolve({ filter: /^fj-wasm$/ }, () => ({ path: 'fj-wasm', namespace: 'fjw' }));
    builder.onLoad({ filter: /.*/, namespace: 'fjw' }, () => ({
      contents: `${glue}\nexport const WASM_B64 = ${JSON.stringify(wasmB64)};\n`,
      loader: 'js',
    }));
  },
};

const shared = {
  bundle: true,
  target: 'es2022',
  write: false,
  plugins: [fjWasmPlugin],
  legalComments: 'none',
};

// Build identity, stamped into the artifacts only (never the TS sources):
// the wasm crate's version, the commit, and whether the tree is clean. No
// git (source tarball) → "unknown" and dirty: a stamp must not claim a
// commit it cannot prove.
const manifest = readFileSync(join(root, 'crates/fj-wasm/Cargo.toml'), 'utf8');
const packageSection = manifest.split(/^\[package\]\s*$/m)[1]?.split(/^\[/m)[0];
const version = packageSection?.match(/^version\s*=\s*"([^"]+)"/m)?.[1];
if (!version) {
  console.error('error: no [package] version in crates/fj-wasm/Cargo.toml');
  process.exit(1);
}
const git = (...args) => {
  const r = spawnSync('git', args, { cwd: root, encoding: 'utf8' });
  return r.status === 0 ? r.stdout.trim() : null;
};
const commit = git('rev-parse', 'HEAD') ?? 'unknown';
const dirty = commit === 'unknown' || git('status', '--porcelain') !== '';
const identity = `${version} ${commit}${dirty ? ' dirty' : ''}`;

mkdirSync(join(here, 'dist'), { recursive: true });

/** Write an artifact and its `<hex>  <name>` sha256 sidecar. */
const emit = (name, text) => {
  const bytes = Buffer.from(text, 'utf8');
  const path = join(here, 'dist', name);
  const sha256 = createHash('sha256').update(bytes).digest('hex');
  writeFileSync(path, bytes);
  writeFileSync(`${path}.sha256`, `${sha256}  ${name}\n`);
  console.log(`wrote ${path} (${(bytes.length / 1024 / 1024).toFixed(2)} MiB) sha256 ${sha256}`);
};

// 1. Library: ESM, all exports intact, importable as `import { Jaunt } from './fj.js'`.
const lib = await build({ ...shared, entryPoints: [join(here, 'src/library.ts')], format: 'esm' });
emit(
  'fj.js',
  `// filejaunt ${identity}\n${lib.outputFiles[0].text}\n` +
    `export const FJ_BUILD = ${JSON.stringify({ version, commit, dirty })};\n`,
);

// 2. Example app: IIFE inlined into the reference HTML. The identity is an
//    HTML comment ahead of the doctype (comments there keep standards mode).
const example = await build({ ...shared, entryPoints: [join(here, 'src/main.ts')], format: 'iife' });
const js = example.outputFiles[0].text.replace(/<\/script/gi, '<\\/script');
// CSP: the only script is this inline module, pinned by its hash (no
// 'unsafe-inline'); wasm needs 'wasm-unsafe-eval'; styles stay inline.
const scriptText = `\n${js}\n`;
const scriptHash = 'sha256-' + createHash('sha256').update(scriptText).digest('base64');
const csp =
  `default-src 'none'; script-src '${scriptHash}' 'wasm-unsafe-eval'; ` +
  "style-src 'unsafe-inline'; img-src data:; media-src blob:; base-uri 'none'; form-action 'none'";
const html = readFileSync(join(here, 'index.html'), 'utf8')
  .replace(
    '<!--FJ_SCRIPT-->',
    () => `<script type="module">${scriptText}</script>`,
  )
  .replace(
    /<meta http-equiv="Content-Security-Policy"[^>]*>/,
    () => `<meta http-equiv="Content-Security-Policy" content="${csp}">`,
  );
emit('filejaunt.html', `<!-- filejaunt ${identity} -->\n${html}`);

console.log(`identity: ${identity}`);
