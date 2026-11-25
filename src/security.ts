import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { isIP } from "node:net";

export class SecurityPolicyError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "SecurityPolicyError";
    this.code = code;
  }
}

const SECRET_PATTERNS: Array<[RegExp, string]> = [
  [/\b(?:sk|rk|pk|ghp|gho|AIza|xoxb|whsec)[-_A-Za-z0-9]{10,}\b/g, "[REDACTED_KEY]"],
  [/\bBearer\s+[A-Za-z0-9._\-]{8,}\b/gi, "Bearer [REDACTED]"],
  [/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, "[REDACTED_EMAIL]"],
];

export function redactSecrets(input: string): string {
  let out = input;
  for (const [rx, replacement] of SECRET_PATTERNS) {
    out = out.replace(rx, replacement);
  }
  return out;
}

export function sha256Hex(raw: string | Buffer): string {
  return createHash("sha256").update(raw).digest("hex");
}

export interface SignatureVerifyResult {
  valid: boolean;
  reason: string;
  computedHex?: string;
}

export function computeHmacSha256Hex(rawBody: string | Buffer, secret: string, timestampSec?: number): string {
  const hmac = createHmac("sha256", secret);
  if (timestampSec !== undefined) {
    hmac.update(`${timestampSec}.`);
  }
  hmac.update(rawBody);
  return hmac.digest("hex");
}

export function verifyWebhookSignature(params: {
  rawBody: string | Buffer;
  signatureHex: string;
  secret: string;
  timestampSec?: number;
  nowSec?: number;
  maxSkewSec?: number;
}): SignatureVerifyResult {
  const { rawBody, signatureHex, secret, timestampSec } = params;
  if (!secret) {
    return { valid: false, reason: "Missing webhook signing secret" };
  }
  const nowSec = params.nowSec ?? Math.floor(Date.now() / 1000);
  const maxSkewSec = params.maxSkewSec ?? 300;
  if (timestampSec !== undefined) {
    if (!Number.isFinite(timestampSec) || timestampSec <= 0) {
      return { valid: false, reason: "Invalid webhook timestamp" };
    }
    if (Math.abs(nowSec - timestampSec) > maxSkewSec) {
      return { valid: false, reason: `Webhook timestamp outside +/-${maxSkewSec}s replay window` };
    }
  }

  const normalizedHex = signatureHex.trim().replace(/^sha256=/i, "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(normalizedHex)) {
    return { valid: false, reason: "Malformed SHA-256 signature hex" };
  }

  const expectedHex = computeHmacSha256Hex(rawBody, secret, timestampSec);
  const actualBuf = Buffer.from(normalizedHex, "hex");
  const expectedBuf = Buffer.from(expectedHex, "hex");
  if (actualBuf.length !== expectedBuf.length || !timingSafeEqual(actualBuf, expectedBuf)) {
    return { valid: false, reason: "Signature mismatch" };
  }
  return { valid: true, reason: "ok", computedHex: expectedHex };
}

function isPrivateOrBlockedIpv4(ip: string): boolean {
  const parts = ip.split(".").map((n) => Number(n));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a = 0, b = 0] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  return false;
}

function isPrivateOrBlockedHost(rawHost: string): boolean {
  const host = rawHost.replace(/^\[|\]$/g, "").toLowerCase();
  if (!host || host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local")) {
    return true;
  }
  const ipVer = isIP(host);
  if (ipVer === 4) {
    return isPrivateOrBlockedIpv4(host);
  }
  if (ipVer === 6) {
    if (host === "::1" || host === "::" || host.startsWith("fc") || host.startsWith("fd") || host.startsWith("fe80")) {
      return true;
    }
    if (host.startsWith("::ffff:")) {
      return isPrivateOrBlockedIpv4(host.slice("::ffff:".length));
    }
  }
  return false;
}

export function assertSafeTargetUrl(rawUrl: string, allowedHosts: string[]): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new SecurityPolicyError("INVALID_URL", `Invalid target URL: ${redactSecrets(rawUrl)}`);
  }

  if (parsed.protocol !== "https:") {
    throw new SecurityPolicyError("HTTPS_REQUIRED", `Refusing non-HTTPS protocol '${parsed.protocol}'`);
  }
  if (parsed.username || parsed.password) {
    throw new SecurityPolicyError("CREDENTIALS_IN_URL", "URLs must not embed username/password credentials");
  }
  const hostname = parsed.hostname.toLowerCase();
  if (isPrivateOrBlockedHost(hostname)) {
    throw new SecurityPolicyError("SSRF_BLOCKED", `Blocked loopback/private/link-local host '${hostname}'`);
  }
  const normalizedAllow = allowedHosts.map((h) => h.trim().toLowerCase()).filter(Boolean);
  if (normalizedAllow.length === 0 || !normalizedAllow.includes(hostname)) {
    throw new SecurityPolicyError(
      "HOST_NOT_ALLOWED",
      `Target host '${hostname}' is not in explicit allowlist [${normalizedAllow.join(", ")}]`,
    );
  }
  return parsed;
}
