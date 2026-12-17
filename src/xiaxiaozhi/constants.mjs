// SPDX-License-Identifier: AGPL-3.0-only
// Protocol constants for XiaXiaoZhi cloud HTTPS endpoints.
// Protocol endpoints and RSA public keys referenced from Nana7mi0721/xiaxiaozhi (MIT)
// and verified against the official XiaXiaoZhi school-edition desktop configuration.

export const DEFAULT_BASE_URL = "https://fxz.cmfj-ai.com";
export const DEFAULT_HANGYAN_BASE_URL = "https://ai.soho.komect.com";
export const DEFAULT_HANGYAN_OPENAI_BASE_URL = "https://ai.soho.komect.com/ai/llm/gw/v1";
export const DEFAULT_TENANT_ID = "10";
export const DEFAULT_NETWORK_PROFILE = "school";
export const DEFAULT_WECHAT_EDITION = "SCHOOL";
export const DEFAULT_WECHAT_BRAND = "xia";
export const DEFAULT_ENTERPRISE_REDIRECT_URI =
  "http://127.0.0.1:18530/api/desktop/auth/enterprise/oauth/callback";

export const PATHS = {
  smsSend: "/uni-interface-service/assistant/auth/sms/send",
  loginCheck: "/uni-interface-service/assistant/auth/login/check",
  smsLogin: "/uni-interface-service/assistant/auth/login",
  currentUser: "/uni-interface-service/assistant/auth/current",
  enterpriseOrgs: "/uni-interface-service/assistant/auth/enterprise/organizations",
  enterpriseAttempts: "/uni-interface-service/assistant/auth/enterprise/desktop/attempts",
  wechatQrSessions: "/uni-interface-service/assistant/auth/wechat/qr/sessions",
  activityConfig: "/fee-meter-service/assistant/activity/power/config",
  activityEligibility: "/fee-meter-service/assistant/activity/power/eligibility",
  activitySummary: "/fee-meter-service/assistant/activity/power/account/summary",
  activityReceive: "/fee-meter-service/assistant/activity/power/gifts/receive",
  tokenAccount: "/fee-meter-service/api/token-accounts/getAccountInfo",
  models: "/fee-meter-service/api/openresty/models/options",
  hangyanToken: "/fee-meter-service/assistant/hangyan/token",
  hangyanBalance: "/fee-meter-service/assistant/hangyan/balance",
};

export const KNOWN_SERVICE_PREFIXES = [
  "/uni-interface-service",
  "/fee-meter-service",
];

// Public X.509 SPKI RSA-1024 keys distributed by the official desktop client for
// encrypting mobile numbers in transit prior to submission. These are NOT secrets.
export const RSA_PUBLIC_KEYS = {
  login:
    "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCHSKnI5sAVZjJgTvz3LPIAtZpUVLXLkjhiusYQmSX2tcuExAjpA+1+tsPtf6az7zcI76DBMLsr7fIZ/ekZVEOv0D6rniPL/rjjJLcDNtWviWoLG5tGH4IDelxVrIa6GpRXtT6whqj+Inykkc7eNI+cZwwC+Xu0b2kiwvHWu6xWDQIDAQAB",
  check:
    "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCvrz8jdw6T5lH0lOOilhj1pZgz4/0hE0A67i0+lxINtw3AD7FpQmiYO/P2qofEVS5F/Hq/vrLeKVeEjyK8E3VFn2MB8ibVqFbBRxnbxMIpm+X95DSR6irDBQIc8Nq41HJy1bULE8KQrc5uvWStee2h7KyIIAWLQUhiV1vbm6CWMwIDAQAB",
};

export const SUCCESS_CODES = new Set(["0", "200", "1", "0000", "SUCCESS", "OK"]);

export const AUTH_FAILURE_CODES = new Set([
  "401",
  "UC/AUTH_TOKEN_INVALID",
  "TOKEN_INVALID",
  "TOKEN_EXPIRED",
  "AUTH_EXPIRED",
  "SESSION_EXPIRED",
  "UNAUTHORIZED",
]);

// Error codes returned when a non-China-Mobile number attempts SMS login/binding.
export const NON_CMCC_CODES = new Set(["40109", "104102"]);

export const GRANT_OUTCOMES = {
  already: new Set([
    "ALREADY_RECEIVED",
    "ALREADY_RECEIVED_TODAY",
    "TODAY_RECEIVED",
    "FIRST_GIFT_RECEIVED_TODAY",
    "DAILY_GIFT_RECEIVED_TODAY",
  ]),
  quota: "QUOTA_EXHAUSTED",
  totalLimit: "DAILY_TOTAL_LIMIT_REACHED",
  firstPriority: "FIRST_GIFT_PRIORITY",
  notVisible: "ACTIVITY_NOT_VISIBLE",
  disabled: "GIFT_DISABLED",
};
