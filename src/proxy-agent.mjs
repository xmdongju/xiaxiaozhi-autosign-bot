// SPDX-License-Identifier: AGPL-3.0-only
// Minimal pure-JS RFC 1928 socks5h:// HTTPS transport scoped to campus-network
// hosts: xmu.edu.cn (SSO/CAS) plus the XiaXiaoZhi cloud upstream.

import https from "node:https";
import net from "node:net";
import tls from "node:tls";

const NULL_BODY_STATUSES = new Set([101, 204, 205, 304]);

// Hosts that are NOT *.xmu.edu.cn yet still require the campus network: the
// XiaXiaoZhi cloud upstream fxz.cmfj-ai.com, whose nginx source-IP allowlist
// answers non-campus clients with a static HTTP 403 on /fee-meter-service/* and
// /uni-interface-service/*. Keep aligned with the default XXZ_BASE_URL host and
// with the securelink sidecar's own domain allowlist (e.g. XMU_VPN_DOMAINS).
const CAMPUS_ONLY_UPSTREAM_HOSTS = new Set(["fxz.cmfj-ai.com"]);

function normalizeHostname(hostname) {
  return String(hostname ?? "")
    .trim()
    .toLowerCase()
    .replace(/\.+$/, "");
}

/**
 * Return true only for xmu.edu.cn and its subdomains.
 */
export function isXmuCampusHost(hostname) {
  const host = normalizeHostname(hostname);
  return host === "xmu.edu.cn" || host.endsWith(".xmu.edu.cn");
}

/**
 * Return true for hosts that must traverse the campus VPN: xmu.edu.cn (SSO/CAS)
 * and campus-allowlisted upstreams such as the XiaXiaoZhi cloud.
 */
export function needsCampusNetwork(hostname) {
  const host = normalizeHostname(hostname);
  return isXmuCampusHost(host) || CAMPUS_ONLY_UPSTREAM_HOSTS.has(host);
}

/**
 * Parse and validate a socks5h://host:port URL (remote DNS resolution only).
 */
export function parseSocks5ProxyUrl(raw) {
  const text = String(raw ?? "").trim();
  if (!text) return null;
  let parsed;
  try {
    parsed = new URL(text);
  } catch {
    throw new Error("Invalid XMU_SOCKS5_PROXY URL.");
  }
  if (parsed.protocol !== "socks5h:") {
    throw new Error("Only socks5h:// proxies are supported.");
  }
  if (parsed.username || parsed.password) {
    throw new Error("SOCKS5 proxy credentials are not supported.");
  }
  const port = Number.parseInt(parsed.port, 10);
  if (!parsed.hostname || !Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error("Invalid XMU_SOCKS5_PROXY host or port.");
  }
  return { host: parsed.hostname.replace(/^\[|\]$/g, ""), port };
}

/**
 * Determine whether a target URL should traverse the configured XMU SOCKS5h proxy.
 */
export function shouldUseSocks5(url, socks5Proxy) {
  if (!socks5Proxy) return false;
  try {
    const parsed = url instanceof URL ? url : new URL(String(url));
    return needsCampusNetwork(parsed.hostname);
  } catch {
    return false;
  }
}

/**
 * Perform a minimal RFC 1928 no-auth SOCKS5h CONNECT handshake (ATYP=0x03 domain).
 * Fails closed on any proxy error, timeout, auth requirement, or unexpected reply.
 */
export function openSocks5Tunnel({ proxyHost, proxyPort, targetHost, targetPort, timeoutMs = 15000, signal }) {
  const hostBytes = Buffer.from(String(targetHost), "utf8");
  if (hostBytes.length === 0 || hostBytes.length > 255) {
    return Promise.reject(new Error("SOCKS5 target hostname length out of range."));
  }
  if (!Number.isInteger(targetPort) || targetPort < 1 || targetPort > 65535) {
    return Promise.reject(new Error("SOCKS5 target port out of range."));
  }

  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(signal.reason ?? new DOMException("Aborted", "AbortError"));
      return;
    }

    const socket = net.createConnection({ host: proxyHost, port: proxyPort });
    let stage = "greeting";
    let buf = Buffer.alloc(0);
    let settled = false;

    const cleanup = () => {
      if (timer) clearTimeout(timer);
      signal?.removeEventListener?.("abort", onAbort);
      socket.removeListener("data", onData);
      socket.removeListener("error", onError);
      socket.removeListener("close", onClose);
      socket.removeListener("connect", onConnect);
    };

    const fail = (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      socket.destroy();
      reject(err);
    };

    const onAbort = () => fail(signal?.reason ?? new DOMException("Aborted", "AbortError"));
    const onError = (err) => fail(new Error(`SOCKS5 proxy connection failed: ${err?.code || err?.message || "error"}`));
    const onClose = () => fail(new Error("SOCKS5 proxy closed connection during handshake."));

    const timer = setTimeout(() => {
      fail(new Error("SOCKS5 proxy handshake timed out."));
    }, timeoutMs);
    timer.unref?.();

    signal?.addEventListener?.("abort", onAbort, { once: true });

    const onConnect = () => {
      // VER=5, NMETHODS=1, METHOD=0x00 (no auth)
      socket.write(Buffer.from([0x05, 0x01, 0x00]));
    };

    const onData = (chunk) => {
      buf = buf.length ? Buffer.concat([buf, chunk]) : chunk;
      if (stage === "greeting") {
        if (buf.length < 2) return;
        const ver = buf[0];
        const method = buf[1];
        buf = buf.subarray(2);
        if (ver !== 0x05 || method !== 0x00) {
          fail(new Error(`SOCKS5 proxy rejected no-auth greeting (ver=${ver}, method=${method}).`));
          return;
        }
        stage = "connect";
        const req = Buffer.alloc(4 + 1 + hostBytes.length + 2);
        req[0] = 0x05; // VER
        req[1] = 0x01; // CMD=CONNECT
        req[2] = 0x00; // RSV
        req[3] = 0x03; // ATYP=DOMAINNAME (remote DNS)
        req[4] = hostBytes.length;
        hostBytes.copy(req, 5);
        req.writeUInt16BE(targetPort, 5 + hostBytes.length);
        socket.write(req);
      }

      if (stage === "connect") {
        if (buf.length < 4) return;
        const ver = buf[0];
        const rep = buf[1];
        const atyp = buf[3];
        if (ver !== 0x05) {
          fail(new Error(`SOCKS5 proxy returned invalid version (${ver}).`));
          return;
        }
        if (rep !== 0x00) {
          fail(new Error(`SOCKS5 proxy CONNECT denied/failed (reply=0x${rep.toString(16)}).`));
          return;
        }
        let headerLen = 4;
        if (atyp === 0x01) headerLen += 4 + 2;
        else if (atyp === 0x04) headerLen += 16 + 2;
        else if (atyp === 0x03) {
          if (buf.length < 5) return;
          headerLen += 1 + buf[4] + 2;
        } else {
          fail(new Error(`SOCKS5 proxy returned unsupported ATYP (${atyp}).`));
          return;
        }
        if (buf.length < headerLen) return;
        const leftover = buf.subarray(headerLen);
        settled = true;
        cleanup();
        if (leftover.length > 0) socket.unshift(leftover);
        resolve(socket);
      }
    };

    socket.on("connect", onConnect);
    socket.on("data", onData);
    socket.on("error", onError);
    socket.on("close", onClose);
  });
}

function normalizeHeadersObject(headers) {
  const out = {};
  if (!headers) return out;
  const h = headers instanceof Headers ? headers : new Headers(headers);
  h.forEach((value, key) => {
    out[key] = value;
  });
  return out;
}

/**
 * Execute an HTTP(S) request, routing campus-network hosts (xmu.edu.cn and the
 * XiaXiaoZhi upstream) through socks5hProxy when configured.
 * All other hosts go direct via fetchImpl.
 */
export async function requestWithProxy(
  url,
  init = {},
  { socks5Proxy = null, timeoutMs = 15000, fetchImpl = (...args) => globalThis.fetch(...args), maxBytes = 1_048_576 } = {},
) {
  const target = url instanceof URL ? url : new URL(String(url));
  const useProxy = shouldUseSocks5(target, socks5Proxy);

  if (!useProxy) {
    const signal = init.signal ?? AbortSignal.timeout(timeoutMs);
    return fetchImpl(target.href, {
      ...init,
      redirect: init.redirect ?? "manual",
      signal,
    });
  }

  if (target.protocol !== "https:") {
    throw new Error("Only https:// targets are permitted over XMU_SOCKS5_PROXY.");
  }
  const proxy = parseSocks5ProxyUrl(socks5Proxy);
  const targetPort = target.port ? Number.parseInt(target.port, 10) : 443;
  const rawSocket = await openSocks5Tunnel({
    proxyHost: proxy.host,
    proxyPort: proxy.port,
    targetHost: target.hostname,
    targetPort,
    timeoutMs,
    signal: init.signal,
  });

  const tlsSocket = tls.connect({
    socket: rawSocket,
    servername: target.hostname,
    rejectUnauthorized: true,
  });

  const bodyBuf =
    init.body === undefined || init.body === null
      ? null
      : Buffer.isBuffer(init.body)
        ? init.body
        : typeof init.body === "string"
          ? Buffer.from(init.body, "utf8")
          : Buffer.from(init.body);

  const reqHeaders = normalizeHeadersObject(init.headers);
  if (bodyBuf && !reqHeaders["content-length"]) {
    reqHeaders["content-length"] = String(bodyBuf.byteLength);
  }

  return new Promise((resolve, reject) => {
    let settled = false;
    const finishErr = (err) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      init.signal?.removeEventListener?.("abort", onAbort);
      tlsSocket.destroy();
      reject(err);
    };

    const req = https.request(
      {
        host: target.hostname,
        port: targetPort,
        method: String(init.method ?? "GET").toUpperCase(),
        path: `${target.pathname}${target.search}`,
        headers: reqHeaders,
        agent: false,
        createConnection: () => tlsSocket,
      },
      (res) => {
        const chunks = [];
        let total = 0;
        res.on("data", (chunk) => {
          total += chunk.byteLength;
          if (total > maxBytes) {
            req.destroy();
            finishErr(new Error("Proxied response exceeded maximum allowed size."));
            return;
          }
          chunks.push(chunk);
        });
        res.on("error", finishErr);
        res.on("end", () => {
          if (settled) return;
          settled = true;
          if (timer) clearTimeout(timer);
          init.signal?.removeEventListener?.("abort", onAbort);
          const headers = new Headers();
          for (const [k, v] of Object.entries(res.headers)) {
            if (Array.isArray(v)) {
              for (const item of v) headers.append(k, item);
            } else if (v !== undefined) {
              headers.set(k, String(v));
            }
          }
          const status = res.statusCode ?? 502;
          const payload = NULL_BODY_STATUSES.has(status) ? null : Buffer.concat(chunks, total);
          resolve(new Response(payload, { status, statusText: res.statusMessage ?? "", headers }));
        });
      },
    );

    const onAbort = () => {
      req.destroy();
      finishErr(init.signal?.reason ?? new DOMException("Aborted", "AbortError"));
    };
    if (init.signal?.aborted) {
      onAbort();
      return;
    }
    init.signal?.addEventListener?.("abort", onAbort, { once: true });

    const timer = setTimeout(() => {
      req.destroy();
      finishErr(new Error("Proxied HTTPS request timed out."));
    }, timeoutMs);
    timer.unref?.();

    req.on("error", finishErr);
    if (bodyBuf) req.write(bodyBuf);
    req.end();
  });
}
