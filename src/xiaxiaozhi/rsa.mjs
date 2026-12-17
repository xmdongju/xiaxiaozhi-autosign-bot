// SPDX-License-Identifier: AGPL-3.0-only
// RSA-PKCS1 v1.5 phone encryption helpers (referenced from Nana7mi0721/xiaxiaozhi, MIT).

import { constants as cryptoConstants, createPublicKey, publicEncrypt } from "node:crypto";
import { RSA_PUBLIC_KEYS } from "./constants.mjs";

const keyCache = new Map();

function keyObjectFor(publicKeyBase64) {
  const raw = String(publicKeyBase64 ?? "").trim();
  if (!raw) throw new Error("Missing RSA public key.");
  const cached = keyCache.get(raw);
  if (cached) return cached;
  const body = raw.match(/.{1,64}/g)?.join("\n") ?? raw;
  const pem = `-----BEGIN PUBLIC KEY-----\n${body}\n-----END PUBLIC KEY-----`;
  const keyObj = createPublicKey(pem);
  keyCache.set(raw, keyObj);
  return keyObj;
}

/**
 * Validate a mainland China 11-digit mobile number.
 */
export function validatePhone(raw) {
  const value = String(raw ?? "").trim();
  if (!/^1[3-9]\d{9}$/.test(value)) {
    throw new Error("请输入正确的 11 位中国大陆手机号。");
  }
  return value;
}

/**
 * Encrypt UTF-8 text using RSA PKCS#1 v1.5 and return base64 ciphertext.
 */
export function encryptRsaPkcs1(value, publicKeyBase64) {
  const input = Buffer.from(String(value ?? ""), "utf8");
  if (input.length === 0) throw new Error("Encryption input must not be empty.");
  return publicEncrypt(
    {
      key: keyObjectFor(publicKeyBase64),
      padding: cryptoConstants.RSA_PKCS1_PADDING,
    },
    input,
  ).toString("base64");
}

export function encryptPhoneForSms(phone) {
  return encryptRsaPkcs1(validatePhone(phone), RSA_PUBLIC_KEYS.login);
}

export function encryptPhoneForCheck(phone) {
  return encryptRsaPkcs1(validatePhone(phone), RSA_PUBLIC_KEYS.check);
}
