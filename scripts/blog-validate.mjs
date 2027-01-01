#!/usr/bin/env node
/**
 * Grexie Blog validator & index.json manifest helper (zero external dependencies).
 *
 * Usage:
 *   node scripts/blog-validate.mjs <file-or-dir>...
 *   node scripts/blog-validate.mjs --check-drafts blog-drafts
 *   node scripts/blog-validate.mjs --require-images --emit-meta path/to/post.md
 *   node scripts/blog-validate.mjs --require-images --merge-index cur.json --out-index next.json path/to/post.md
 */

import fs from "node:fs";
import path from "node:path";

const MAX_POST_BYTES = 512 * 1024;
const MAX_IMAGE_BYTES = 8 * 1024 * 1024;
const ALLOWED_IMAGE_EXTS = new Set([
  ".png",
  ".jpg",
  ".jpeg",
  ".webp",
  ".gif",
  ".avif",
  ".svg",
]);
const DEFAULT_AUTHOR = "Grexie Team";

function stripQuotes(v) {
  const t = v.trim();
  if (
    t.length >= 2 &&
    ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'")))
  ) {
    return t.slice(1, -1).trim();
  }
  return t;
}

function isValidSlug(slug) {
  if (!slug || slug.length > 160 || slug.startsWith(".")) return false;
  const lower = slug.toLowerCase();
  if (
    lower === "readme" ||
    lower === "readme.txt" ||
    lower === "index" ||
    lower === "index.json"
  ) {
    return false;
  }
  return /^[a-z0-9][a-z0-9_-]*$/.test(slug);
}

function isForbiddenRelPath(rel) {
  if (!rel || rel.startsWith("/") || rel.endsWith("/") || rel.includes("\\")) return true;
  if (/[\x00-\x1f\x7f]/.test(rel)) return true;
  for (const seg of rel.split("/")) {
    const l = seg.toLowerCase();
    if (!seg || seg.startsWith(".") || l === "readme.txt" || l === "index.json") {
      return true;
    }
  }
  return false;
}

function isStrictIsoDate(raw) {
  const d = String(raw || "").split("T")[0].trim();
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(d);
  if (!m) return false;
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  if (month < 1 || month > 12 || day < 1) return false;
  const dt = new Date(Date.UTC(year, month - 1, day));
  return (
    dt.getUTCFullYear() === year &&
    dt.getUTCMonth() === month - 1 &&
    dt.getUTCDate() === day
  );
}

function parseFrontmatter(raw) {
  const src = raw.startsWith("\ufeff") ? raw.slice(1) : raw;
  const match = /^---\r?\n([\s\S]*?)\r?\n(?:---|\.\.\.)(?:\r?\n|$)/.exec(src);
  if (!match) {
    return { fm: null, body: src };
  }
  const yaml = match[1];
  const body = src.slice(match[0].length);
  const fm = {
    title: "",
    date: "",
    summary: "",
    author: "",
    image: "",
    status: "",
    tags: [],
  };
  let inTagsList = false;
  for (const rawLine of yaml.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    if (inTagsList && line.startsWith("- ")) {
      const tag = stripQuotes(line.slice(2));
      if (tag) fm.tags.push(tag);
      continue;
    }
    inTagsList = false;
    const colon = line.indexOf(":");
    if (colon === -1) continue;
    const key = line.slice(0, colon).trim().toLowerCase();
    const val = stripQuotes(line.slice(colon + 1));
    switch (key) {
      case "title":
        if (val) fm.title = val;
        break;
      case "date":
        if (val) fm.date = val;
        break;
      case "summary":
      case "description":
      case "excerpt":
        if (val) fm.summary = val;
        break;
      case "author":
        if (val) fm.author = val;
        break;
      case "image":
      case "cover":
        if (val) fm.image = val;
        break;
      case "status":
        if (val) fm.status = val.toLowerCase();
        break;
      case "tags":
        if (!val) {
          inTagsList = true;
        } else {
          const inner = val.replace(/^\[/, "").replace(/\]$/, "");
          for (const part of inner.split(",")) {
            const t = stripQuotes(part);
            if (t) fm.tags.push(t);
          }
        }
        break;
      default:
        break;
    }
  }
  return { fm, body };
}

function stripCodeFences(markdown) {
  const lines = markdown.split(/\r?\n/);
  const out = [];
  let inFence = false;
  for (const line of lines) {
    if (/^\s*```/.test(line)) {
      inFence = !inFence;
      continue;
    }
    if (!inFence) out.push(line);
  }
  return out.join("\n");
}

function extractExcerpt(body) {
  const stripped = stripCodeFences(body);
  for (const block of stripped.split(/\n\s*\n/)) {
    const trimmed = block.trim();
    if (
      !trimmed ||
      trimmed.startsWith("#") ||
      trimmed.startsWith(">") ||
      trimmed.startsWith("- ") ||
      trimmed.startsWith("* ") ||
      trimmed.startsWith("|") ||
      trimmed.startsWith("<!--") ||
      trimmed.startsWith("$$")
    ) {
      continue;
    }
    const plain = trimmed
      .replace(/!\[[^\]]*\]\([^)]*\)/g, "")
      .replace(/\[([^\]]+)\]\([^)]*\)/g, "$1")
      .replace(/[`*_~]/g, "")
      .replace(/\s+/g, " ")
      .trim();
    if (plain.length >= 20) {
      return plain.length <= 190 ? plain : `${plain.slice(0, 189).trimEnd()}…`;
    }
  }
  return "";
}

function estimateReadingMinutes(body) {
  const words = body.trim() ? body.trim().split(/\s+/).length : 0;
  return Math.max(1, Math.floor(words / 220));
}

function validateImageRef(ref, baseDir, requireImages, errors, localImages) {
  const url = String(ref || "").trim();
  if (!url) return;
  if (/[\x00-\x1f\x7f\s\\]/.test(url) || url.startsWith("//")) {
    errors.push(`invalid image URL: ${url}`);
    return;
  }
  if (url.startsWith("https://")) return;
  if (url.includes(":")) {
    errors.push(`disallowed image URI scheme: ${url}`);
    return;
  }
  let rel = url;
  if (rel.startsWith("/blog/")) {
    rel = rel.slice("/blog/".length);
  } else if (rel.startsWith("/")) {
    const ext = path.extname(rel).toLowerCase();
    if (!ALLOWED_IMAGE_EXTS.has(ext) || rel.includes("..")) {
      errors.push(`disallowed root-relative image path: ${url}`);
    }
    return;
  } else {
    rel = rel.replace(/^\.\//, "");
  }

  if (isForbiddenRelPath(rel)) {
    errors.push(`forbidden image path (dotfile, traversal, or reserved name): ${url}`);
    return;
  }
  const ext = path.extname(rel).toLowerCase();
  if (!ALLOWED_IMAGE_EXTS.has(ext)) {
    errors.push(`unsupported image extension "${ext || "(none)"}" for ${url}`);
    return;
  }

  const diskPath = path.resolve(baseDir, rel);
  if (fs.existsSync(diskPath)) {
    const st = fs.statSync(diskPath);
    if (!st.isFile() || st.size === 0) {
      errors.push(`image file is empty or not a regular file: ${rel}`);
      return;
    }
    if (st.size > MAX_IMAGE_BYTES) {
      errors.push(`image exceeds 8 MiB limit (${st.size} bytes): ${rel}`);
      return;
    }
    localImages.add(rel);
  } else if (requireImages) {
    errors.push(`referenced local image file not found: ${diskPath}`);
  }
}

function validatePostFile(filePath, opts) {
  const errors = [];
  const fileName = path.basename(filePath);
  if (!fileName.endsWith(".md")) {
    errors.push("post filename must end with .md");
    return { errors, meta: null };
  }
  const slug = fileName.slice(0, -3);
  if (!isValidSlug(slug)) {
    errors.push(
      `invalid slug "${slug}" (must be lowercase ASCII [a-z0-9-_], <= 160 chars, not dot-prefixed or reserved)`
    );
  }

  const stat = fs.statSync(filePath);
  if (!stat.isFile()) {
    errors.push("target is not a regular file");
    return { errors, meta: null };
  }
  if (stat.size === 0) {
    errors.push("post file is empty");
  }
  if (stat.size > MAX_POST_BYTES) {
    errors.push(`post exceeds 512 KiB limit (${stat.size} bytes)`);
  }

  const buf = fs.readFileSync(filePath);
  // Reject illegal XML 1.0 C0 control characters (keep TAB 0x09, LF 0x0A, CR 0x0D)
  for (let i = 0; i < buf.length; i++) {
    const b = buf[i];
    if (b < 0x20 && b !== 0x09 && b !== 0x0a && b !== 0x0d) {
      errors.push(`contains illegal XML control byte 0x${b.toString(16).padStart(2, "0")}`);
      break;
    }
  }

  const raw = buf.toString("utf8");
  const { fm, body } = parseFrontmatter(raw);
  if (!fm) {
    errors.push("missing YAML frontmatter block (--- ... ---)");
    return { errors, meta: null };
  }

  if (!fm.title) {
    errors.push("frontmatter missing required non-empty `title`");
  }
  if (!fm.date) {
    errors.push("frontmatter missing required `date` (YYYY-MM-DD)");
  } else if (!isStrictIsoDate(fm.date)) {
    errors.push(`frontmatter \`date\` is not a valid calendar YYYY-MM-DD date: "${fm.date}"`);
  }

  if (!opts.checkDrafts && fm.status === "draft") {
    errors.push("post has `status: draft`; remove `status: draft` before publishing");
  }

  const nonCodeBody = stripCodeFences(body);
  if (/<script[\s>]/i.test(nonCodeBody)) {
    errors.push("raw <script> tag is not permitted in Markdown posts");
  }
  if (/\]\(\s*(?:javascript|vbscript|data):/i.test(nonCodeBody)) {
    errors.push("disallowed dangerous URI scheme (javascript:/vbscript:/data:) in Markdown link");
  }

  const assetsBase = opts.assetsDir ? path.resolve(opts.assetsDir) : path.dirname(filePath);
  const localImages = new Set();

  if (fm.image) {
    validateImageRef(fm.image, assetsBase, opts.requireImages, errors, localImages);
  }

  const imgRegex = /!\[[^\]]*\]\(\s*([^\s)]+)(?:\s+["'][^"']*["'])?\s*\)/g;
  let m;
  while ((m = imgRegex.exec(nonCodeBody)) !== null) {
    validateImageRef(m[1], assetsBase, opts.requireImages, errors, localImages);
  }

  const summary = fm.summary || extractExcerpt(body);
  const author = fm.author || DEFAULT_AUTHOR;
  let normalizedImage = null;
  if (fm.image) {
    if (fm.image.startsWith("https://") || fm.image.startsWith("/")) {
      normalizedImage = fm.image;
    } else {
      normalizedImage = `/blog/${fm.image.replace(/^\.\//, "")}`;
    }
  }

  const meta = {
    slug,
    title: fm.title,
    date: fm.date,
    summary,
    author,
    tags: fm.tags,
    image: normalizedImage,
    reading_minutes: estimateReadingMinutes(body),
    local_images: [...localImages].sort(),
  };
  return { errors, meta };
}

function collectMarkdownFiles(targets, checkDrafts) {
  const files = [];
  for (const target of targets) {
    const resolved = path.resolve(target);
    if (!fs.existsSync(resolved)) {
      throw new Error(`path not found: ${target}`);
    }
    const st = fs.statSync(resolved);
    if (st.isFile()) {
      files.push(resolved);
    } else if (st.isDirectory()) {
      for (const entry of fs.readdirSync(resolved, { withFileTypes: true })) {
        if (!entry.isFile()) continue;
        if (!entry.name.endsWith(".md")) continue;
        if (!checkDrafts && entry.name.startsWith(".")) continue;
        files.push(path.join(resolved, entry.name));
      }
    }
  }
  return files.sort();
}

function main() {
  const args = process.argv.slice(2);
  const opts = {
    checkDrafts: false,
    allowEmpty: false,
    requireImages: false,
    emitMeta: false,
    assetsDir: null,
    mergeIndex: null,
    outIndex: null,
    targets: [],
  };

  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--check-drafts") opts.checkDrafts = true;
    else if (a === "--allow-empty") opts.allowEmpty = true;
    else if (a === "--require-images") opts.requireImages = true;
    else if (a === "--emit-meta") opts.emitMeta = true;
    else if (a === "--assets-dir" && i + 1 < args.length) opts.assetsDir = args[++i];
    else if (a === "--merge-index" && i + 1 < args.length) opts.mergeIndex = args[++i];
    else if (a === "--out-index" && i + 1 < args.length) opts.outIndex = args[++i];
    else if (a === "--help" || a === "-h") {
      console.log(
        "Usage: node scripts/blog-validate.mjs [--check-drafts] [--allow-empty] [--require-images] [--assets-dir <dir>] [--emit-meta] [--merge-index <in.json> --out-index <out.json>] <file-or-dir>..."
      );
      process.exit(0);
    } else if (a.startsWith("-")) {
      console.error(`Unknown option: ${a}`);
      process.exit(2);
    } else {
      opts.targets.push(a);
    }
  }

  if (opts.targets.length === 0) {
    console.error("Error: specify at least one Markdown file or directory to validate.");
    process.exit(2);
  }

  let files;
  try {
    files = collectMarkdownFiles(opts.targets, opts.checkDrafts);
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exit(1);
  }

  if (files.length === 0) {
    if (opts.allowEmpty) {
      if (opts.outIndex) {
        fs.writeFileSync(opts.outIndex, "[]\n", "utf8");
      }
      if (!opts.emitMeta) {
        console.log("No Markdown posts found (allowed via --allow-empty).");
      }
      process.exit(0);
    }
    console.error("Error: no Markdown files found in target path(s).");
    process.exit(1);
  }

  let hadErrors = false;
  const metas = [];
  for (const file of files) {
    const { errors, meta } = validatePostFile(file, opts);
    if (errors.length > 0) {
      hadErrors = true;
      console.error(`FAIL ${path.relative(process.cwd(), file)}:`);
      for (const e of errors) console.error(`  - ${e}`);
    } else if (meta) {
      metas.push(meta);
      if (!opts.emitMeta) {
        console.log(`OK   ${path.relative(process.cwd(), file)} (${meta.date}, ${meta.reading_minutes} min read)`);
      }
    }
  }

  if (hadErrors) {
    process.exit(1);
  }

  if (opts.outIndex) {
    let existing = [];
    if (opts.mergeIndex && fs.existsSync(opts.mergeIndex)) {
      const parsed = JSON.parse(fs.readFileSync(opts.mergeIndex, "utf8"));
      if (Array.isArray(parsed)) existing = parsed;
    }
    const bySlug = new Map();
    for (const item of existing) {
      if (item && typeof item.slug === "string" && isValidSlug(item.slug)) {
        bySlug.set(item.slug, item);
      }
    }
    for (const meta of metas) {
      const { local_images: _unused, ...indexEntry } = meta;
      bySlug.set(meta.slug, indexEntry);
    }
    const merged = [...bySlug.values()].sort((a, b) => {
      const d = String(b.date || "").localeCompare(String(a.date || ""));
      return d !== 0 ? d : String(a.slug || "").localeCompare(String(b.slug || ""));
    });
    fs.writeFileSync(opts.outIndex, `${JSON.stringify(merged, null, 2)}\n`, "utf8");
  }

  if (opts.emitMeta) {
    console.log(JSON.stringify(files.length === 1 ? metas[0] : metas, null, 2));
  }
}

main();
