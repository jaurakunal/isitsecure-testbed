// Fail closed: require a strong JWT_SECRET at boot. No fallback literal.
function loadJwtSecret(): string {
  const secret = process.env.JWT_SECRET
  if (!secret || typeof secret !== "string") {
    throw new Error(
      "JWT_SECRET environment variable is not set. Refusing to start with an insecure default."
    )
  }
  // Enforce a minimum length to prevent weak secrets in production.
  // 32 characters ~= 256 bits when using high-entropy random input.
  if (secret.length < 32) {
    throw new Error(
      "JWT_SECRET is too short. It must be at least 32 characters of high-entropy random data."
    )
  }
  if (/^(secret|password|changeme|default|test)$/i.test(secret)) {
    throw new Error("JWT_SECRET appears to be a well-known weak value. Refusing to start.")
  }
  return secret
}

const JWT_SECRET = loadJwtSecret()

// Fixed algorithm — reject anything else (prevents alg:none bypass and algorithm confusion)
const EXPECTED_ALG = "HS256"
const TOKEN_TTL_SECONDS = 60 * 60 // 1 hour

// Minimal base64url helpers (no external dependency needed)
function base64url(str: string): string {
  return Buffer.from(str).toString("base64url")
}

function base64urlDecode(str: string): string {
  return Buffer.from(str, "base64url").toString()
}

function timingSafeEqualStr(a: string, b: string): boolean {
  const crypto = require("crypto")
  const ab = Buffer.from(a)
  const bb = Buffer.from(b)
  if (ab.length !== bb.length) return false
  return crypto.timingSafeEqual(ab, bb)
}

export function signToken(payload: { userId: string; email: string; role: string }) {
  const header = base64url(JSON.stringify({ alg: EXPECTED_ALG, typ: "JWT" }))
  const now = Math.floor(Date.now() / 1000)
  const body = base64url(
    JSON.stringify({ ...payload, iat: now, exp: now + TOKEN_TTL_SECONDS })
  )

  const crypto = require("crypto")
  const signature = crypto
    .createHmac("sha256", JWT_SECRET)
    .update(`${header}.${body}`)
    .digest("base64url")

  return `${header}.${body}.${signature}`
}

export function verifyToken(token: string) {
  try {
    const parts = token.split(".")
    if (parts.length !== 3) return null

    const header = JSON.parse(base64urlDecode(parts[0]))

    // Strictly enforce the expected algorithm. Reject 'none' and any mismatch.
    if (!header || typeof header.alg !== "string" || header.alg !== EXPECTED_ALG) {
      return null
    }

    const crypto = require("crypto")
    const expected = crypto
      .createHmac("sha256", JWT_SECRET)
      .update(`${parts[0]}.${parts[1]}`)
      .digest("base64url")

    if (!timingSafeEqualStr(expected, parts[2])) return null

    const payload = JSON.parse(base64urlDecode(parts[1])) as {
      userId: string
      email: string
      role: string
      iat?: number
      exp?: number
      nbf?: number
    }

    const now = Math.floor(Date.now() / 1000)
    if (typeof payload.exp === "number" && now >= payload.exp) return null
    if (typeof payload.nbf === "number" && now < payload.nbf) return null

    return payload
  } catch {
    return null
  }
}

export function getUserFromRequest(request: Request) {
  const authHeader = request.headers.get("Authorization")
  if (!authHeader?.startsWith("Bearer ")) return null

  const token = authHeader.slice(7)
  return verifyToken(token)
}