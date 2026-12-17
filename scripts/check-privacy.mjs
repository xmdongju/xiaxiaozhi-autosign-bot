#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Privacy & secret hygiene scanner for this public repository.
 *
 * Scans tracked/workspace files (excluding .git, node_modules, and data) for
 * real-looking secrets, PII, non-RFC1918/non-documentation public IPv4 literals,
 * and optional local denylist entries via PRIVACY_DENYLIST (comma-separated)
 * or a gitignored .privacy-denylist file (one literal per line).
 *
 * Never prints matched secret values—only file path, line number, and rule name.
 */

import { existsSync, readdirSync, readFileSync } from "node:fs";
import { extname, join, relative, resolve } from "node:path";

const ROOT = resolve(process.cwd());
const IGNORED_DIRS = new Set([".git", "node_modules", "data"]);
const IGNORED_FILES = new Set([".privacy-denylist"]);
const BINARY_EXTS = new Set([
  ".png",
  ".jpg",
  ".jpeg",
  ".gif",
  ".webp",
  ".ico",
  ".pdf",
  ".zip",
  ".gz",
  ".tar",
  ".exe",
  ".dll",
  ".so",
  ".dylib",
  ".wasm",
]);

const SYNTHETIC_PLACEHOLDER_RE =
  /^(?:tok_synthetic_|key_synthetic_|replace[-_]?|your[-_]?|example[-_]?|change[-_]?me|dummy[-_]?|test[-_]?|placeholder|redacted|<|\$\{)/i;

const RULES = [
  {
    name: "api_key_sk",
    re: /\bsk-[A-Za-z0-9_-]{32,}\b/g,
  },
  {
    name: "jwt_token",
    re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  },
  {
    name: "github_token",
    re: /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g,
  },
  {
    name: "private_key_block",
    re: new RegExp("-----BEGIN (?:[A-Z0-9 ]+ )?PRI" + "VATE KEY-----", "g"),
  },
  {
    name: "cas_tgc_cookie",
    re: new RegExp("\\bCAS" + "TGC\\b", "gi"),
  },
  {
    name: "personal_icu_domain",
    re: new RegExp("\\b[a-z0-9-]+\\.i" + "cu\\b", "gi"),
    ignore: (match) => match.toLowerCase().startsWith("example."),
  },
  {
    name: "bearer_token",
    re: /\bBearer\s+([A-Za-z0-9._~+/=-]{20,})\b/g,
    ignore: (_match, groups) => SYNTHETIC_PLACEHOLDER_RE.test(groups[0] ?? ""),
  },
  {
    name: "mac_auth_token",
    re: /\bMAC\s+id="([^"]{16,})"/g,
    ignore: (_match, groups) => SYNTHETIC_PLACEHOLDER_RE.test(groups[0] ?? ""),
  },
  {
    name: "master_key_literal",
    re: /\bXXZ_MASTER_KEY\s*=\s*["']?([0-9a-fA-F]{64}|[A-Za-z0-9+/=]{40,})["']?/g,
    ignore: (_match, groups) => {
      const v = groups[0] ?? "";
      return SYNTHETIC_PLACEHOLDER_RE.test(v) || /^0+$/.test(v);
    },
  },
  {
    name: "onebot_token_literal",
    re: /\bONEBOT_ACCESS_TOKEN\s*=\s*["']?([^\s"'#]{12,})["']?/g,
    ignore: (_match, groups) => SYNTHETIC_PLACEHOLDER_RE.test(groups[0] ?? ""),
  },
  {
    name: "cn_mobile_number",
    re: /(?<!\d)(1[3-9]\d{9})(?!\d)/g,
    ignore: (match) => match === "13800138000" || /^1380{7}\d$/.test(match),
  },
];

const IPV4_RE = /(?<![0-9.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![0-9.])/g;

function isAllowedIpv4(a, b, c) {
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 0 && c === 2) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  if (a >= 224) return true;
  return false;
}

function loadLocalDenylist() {
  const items = new Set();
  const fromEnv = String(process.env.PRIVACY_DENYLIST ?? "");
  for (const part of fromEnv.split(",")) {
    const trimmed = part.trim();
    if (trimmed.length >= 4) items.add(trimmed);
  }
  const denyFile = join(ROOT, ".privacy-denylist");
  if (existsSync(denyFile)) {
    const raw = readFileSync(denyFile, "utf8");
    for (const line of raw.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (trimmed && !trimmed.startsWith("#") && trimmed.length >= 4) {
        items.add(trimmed);
      }
    }
  }
  return [...items];
}

function walk(dir, out) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (IGNORED_DIRS.has(entry.name)) continue;
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      walk(full, out);
    } else if (entry.isFile()) {
      if (IGNORED_FILES.has(entry.name)) continue;
      if (BINARY_EXTS.has(extname(entry.name).toLowerCase())) continue;
      out.push(full);
    }
  }
}

function scanFile(filePath, denylist) {
  const rel = relative(ROOT, filePath).replaceAll("\\", "/");
  const isLockfile = rel === "package-lock.json";
  const content = readFileSync(filePath, "utf8");
  const lines = content.split(/\r?\n/);
  const findings = [];

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const lineNo = i + 1;

    for (const rule of RULES) {
      if (isLockfile && rule.name === "bearer_token") continue;
      rule.re.lastIndex = 0;
      let m;
      while ((m = rule.re.exec(line)) !== null) {
        if (rule.ignore && rule.ignore(m[0], m.slice(1))) continue;
        findings.push({ file: rel, line: lineNo, rule: rule.name, len: m[0].length });
      }
    }

    if (!isLockfile) {
      IPV4_RE.lastIndex = 0;
      let ip;
      while ((ip = IPV4_RE.exec(line)) !== null) {
        const octets = [Number(ip[1]), Number(ip[2]), Number(ip[3]), Number(ip[4])];
        if (octets.some((n) => n < 0 || n > 255)) continue;
        if (isAllowedIpv4(octets[0], octets[1], octets[2])) continue;
        findings.push({ file: rel, line: lineNo, rule: "public_ipv4_literal", len: ip[0].length });
      }
    }

    const lower = line.toLowerCase();
    for (let d = 0; d < denylist.length; d += 1) {
      if (lower.includes(denylist[d].toLowerCase())) {
        findings.push({
          file: rel,
          line: lineNo,
          rule: `local_denylist_${d + 1}`,
          len: denylist[d].length,
        });
      }
    }
  }

  return findings;
}

function main() {
  const files = [];
  walk(ROOT, files);
  const denylist = loadLocalDenylist();
  const allFindings = [];

  for (const file of files) {
    allFindings.push(...scanFile(file, denylist));
  }

  if (allFindings.length > 0) {
    console.error(`privacy-check FAILED (${allFindings.length} finding(s) across ${files.length} file(s)):`);
    for (const f of allFindings) {
      console.error(`  ${f.file}:${f.line} [${f.rule}] (len=${f.len})`);
    }
    process.exit(1);
  }

  console.log(
    `privacy-check PASSED (${files.length} file(s) scanned, ${denylist.length} local denylist rule(s)).`,
  );
}

main();
