// SPDX-License-Identifier: AGPL-3.0-only
// HMAC-SHA256 MAC request signing for XiaXiaoZhi cloud HTTPS endpoints.
// Referenced from Nana7mi0721/xiaxiaozhi (MIT) and official desktop frontend headers.

import { createHmac, randomBytes, randomUUID } from "node:crypto";
import { DEFAULT_NETWORK_PROFILE, KNOWN_SERVICE_PREFIXES } from "./constants.mjs";

export function createNonce(now = Date.now()) {
  const suffix = randomBytes(4).toString("hex").toUpperCase();
  return `${now}:${suffix}`;
}

export function servicePrefixOf(pathname) {
  const p = String(pathname ?? "");
  return KNOWN_SERVICE_PREFIXES.find((prefix) => p === prefix || p.startsWith(`${prefix}/`)) ?? "";
}

export function stripServicePrefix(pathname) {
  const p = String(pathname ?? "");
  const prefix = servicePrefixOf(p);
  if (!prefix) return p;
  return p === prefix ? "/" : p.slice(prefix.length);
}

/**
 * Compute HMAC-SHA256 MAC Authorization header for a target URL and HTTP method.
 */
export function signMacRequest({
  method,
  url,
  macKey,
  accessToken,
  now = Date.now(),
  nonce = null,
  stripPrefix = false,
}) {
  const target = url instanceof URL ? url : new URL(String(url));
  const verb = String(method ?? "GET").toUpperCase();
  const activeNonce = nonce || createNonce(now);
  const signedPath = stripPrefix ? stripServicePrefix(target.pathname) : target.pathname;
  const signingText = `${activeNonce}\n${verb}\n${signedPath}${target.search}\n${target.host}\n`;
  const mac = createHmac("sha256", String(macKey ?? ""))
    .update(signingText)
    .digest("base64");
  return {
    nonce: activeNonce,
    mac,
    signingText,
    authorization: `MAC id="${accessToken}",nonce="${activeNonce}",mac="${mac}"`,
  };
}

/**
 * Build standard desktop client headers with per-user MAC authentication.
 * Never attaches local-proxy-only x-fxz-auth-access-token / x-fxz-auth-mac-key headers.
 */
export function buildMacHeaders({
  url,
  method = "GET",
  account,
  networkProfile = DEFAULT_NETWORK_PROFILE,
  stripPrefix = false,
  accept = "application/json",
  extraHeaders = {},
  installId = "",
  now = Date.now(),
}) {
  if (!account?.accessToken || !account?.macKey) {
    throw new Error("Account is missing accessToken or macKey.");
  }
  const target = url instanceof URL ? url : new URL(String(url));
  const signed = signMacRequest({
    method,
    url: target,
    macKey: account.macKey,
    accessToken: account.accessToken,
    now,
    stripPrefix,
  });
  const tenantId = String(account.tenantId ?? "10").trim() || "10";
  const headers = new Headers(extraHeaders);
  headers.set("accept", accept);
  headers.set("request-url", target.href);
  headers.set("x-trace-id", randomBytes(16).toString("hex"));
  headers.set("x-request-id", randomUUID());
  if (installId) headers.set("x-install-id", installId);
  headers.set("x-client-type", "DESKTOP");
  headers.set("x-source-system", "FXZ-DESKTOP");
  headers.set("x-fxz-network-profile", networkProfile || DEFAULT_NETWORK_PROFILE);
  headers.set("tenantid", tenantId);
  headers.set("x-tenant-id", tenantId);
  if (account.phoneCipher) headers.set("login-no", String(account.phoneCipher));
  headers.set("authorization", signed.authorization);
  return headers;
}
