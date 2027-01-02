const encoder = new TextEncoder();

export interface IssuedChallenge {
  challenge_token: string;
  challenge_id: string;
  difficulty_bits: number;
  expires_at: number;
  algorithm: "sha256-leading-zero-bits";
  instructions: string;
}

export interface PowVerificationResult {
  ok: boolean;
  challengeId?: string;
  expiresAt?: number;
  difficultyBits?: number;
  errorCode?: string;
  errorMessage?: string;
}

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromBase64Url(input: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]+$/.test(input)) {
    return null;
  }
  const padded = input + "=".repeat((4 - (input.length % 4)) % 4);
  const b64 = padded.replace(/-/g, "+").replace(/_/g, "/");
  try {
    const binary = atob(b64);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

export function constantTimeEqualString(a: string, b: string): boolean {
  const ba = encoder.encode(a);
  const bb = encoder.encode(b);
  const maxLen = Math.max(ba.length, bb.length);
  let diff = ba.length ^ bb.length;
  for (let i = 0; i < maxLen; i += 1) {
    diff |= (i < ba.length ? (ba[i] ?? 0) : 0) ^ (i < bb.length ? (bb[i] ?? 0) : 0);
  }
  return diff === 0;
}

async function hmacSha256(secret: string, message: string): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(message));
  return new Uint8Array(sig);
}

export function countLeadingZeroBits(bytes: Uint8Array): number {
  let count = 0;
  for (let i = 0; i < bytes.length; i += 1) {
    const byte = bytes[i] ?? 0;
    if (byte === 0) {
      count += 8;
      continue;
    }
    for (let bit = 7; bit >= 0; bit -= 1) {
      if ((byte & (1 << bit)) === 0) {
        count += 1;
      } else {
        return count;
      }
    }
  }
  return count;
}

export async function issueChallenge(
  secret: string,
  difficultyBits: number,
  ttlSeconds: number,
  nowMs = Date.now(),
): Promise<IssuedChallenge> {
  const clampedBits = Math.max(8, Math.min(28, Math.floor(difficultyBits)));
  const clampedTtl = Math.max(60, Math.min(3600, Math.floor(ttlSeconds)));
  const nowSec = Math.floor(nowMs / 1000);
  const expiresAt = nowSec + clampedTtl;

  const randBytes = new Uint8Array(12);
  crypto.getRandomValues(randBytes);
  const challengeId = toBase64Url(randBytes);

  const payload = `v1.${challengeId}.${clampedBits}.${expiresAt}`;
  const sig = await hmacSha256(secret, payload);
  const challengeToken = `${payload}.${toBase64Url(sig)}`;

  return {
    challenge_token: challengeToken,
    challenge_id: challengeId,
    difficulty_bits: clampedBits,
    expires_at: expiresAt,
    algorithm: "sha256-leading-zero-bits",
    instructions:
      `Find any string 'nonce' (1-128 chars) such that SHA-256("${challengeToken}:" + nonce) has at least ${clampedBits} leading zero bits.`,
  };
}

export async function verifyChallengeSolution(
  secret: string,
  challengeToken: string,
  nonce: string,
  nowMs = Date.now(),
): Promise<PowVerificationResult> {
  if (!challengeToken || !nonce || nonce.length > 128) {
    return {
      ok: false,
      errorCode: "invalid_pow_format",
      errorMessage: "Missing or malformed PoW challenge_token or nonce.",
    };
  }

  const parts = challengeToken.split(".");
  if (parts.length !== 5 || parts[0] !== "v1") {
    return {
      ok: false,
      errorCode: "invalid_challenge_token",
      errorMessage: "Challenge token format is invalid.",
    };
  }

  const [, challengeId, bitsStr, expStr, sigB64] = parts;
  if (!challengeId || !/^[A-Za-z0-9_-]{8,32}$/.test(challengeId)) {
    return {
      ok: false,
      errorCode: "invalid_challenge_token",
      errorMessage: "Challenge ID is invalid.",
    };
  }

  if (!bitsStr || !/^[1-9]\d{0,1}$/.test(bitsStr)) {
    return {
      ok: false,
      errorCode: "invalid_challenge_token",
      errorMessage: "Challenge difficulty is invalid.",
    };
  }
  if (!expStr || !/^[1-9]\d{8,11}$/.test(expStr)) {
    return {
      ok: false,
      errorCode: "invalid_challenge_token",
      errorMessage: "Challenge expiration is invalid.",
    };
  }

  const difficultyBits = Number.parseInt(bitsStr, 10);
  const expiresAt = Number.parseInt(expStr, 10);
  if (!Number.isInteger(difficultyBits) || difficultyBits < 8 || difficultyBits > 28) {
    return {
      ok: false,
      errorCode: "invalid_challenge_token",
      errorMessage: "Challenge difficulty is invalid.",
    };
  }
  if (!Number.isInteger(expiresAt) || expiresAt <= 0) {
    return {
      ok: false,
      errorCode: "invalid_challenge_token",
      errorMessage: "Challenge expiration is invalid.",
    };
  }

  const providedSig = sigB64 ? fromBase64Url(sigB64) : null;
  if (!providedSig || providedSig.length !== 32) {
    return {
      ok: false,
      errorCode: "invalid_challenge_signature",
      errorMessage: "Challenge signature is malformed.",
    };
  }

  const payload = `v1.${challengeId}.${difficultyBits}.${expiresAt}`;
  if (challengeToken !== `${payload}.${sigB64}`) {
    return {
      ok: false,
      errorCode: "invalid_challenge_token",
      errorMessage: "Challenge token format is non-canonical.",
    };
  }
  const expectedSig = await hmacSha256(secret, payload);
  if (!constantTimeEqual(providedSig, expectedSig)) {
    return {
      ok: false,
      errorCode: "invalid_challenge_signature",
      errorMessage: "Challenge signature verification failed.",
    };
  }

  const nowSec = Math.floor(nowMs / 1000);
  if (nowSec > expiresAt) {
    return {
      ok: false,
      errorCode: "challenge_expired",
      errorMessage: "Challenge token has expired; request a new challenge.",
    };
  }

  const digestBuf = await crypto.subtle.digest(
    "SHA-256",
    encoder.encode(`${challengeToken}:${nonce}`),
  );
  const zeroBits = countLeadingZeroBits(new Uint8Array(digestBuf));
  if (zeroBits < difficultyBits) {
    return {
      ok: false,
      errorCode: "insufficient_pow",
      errorMessage: `Proof-of-work hash had ${zeroBits} leading zero bits; ${difficultyBits} required.`,
    };
  }

  return {
    ok: true,
    challengeId,
    expiresAt,
    difficultyBits,
  };
}
