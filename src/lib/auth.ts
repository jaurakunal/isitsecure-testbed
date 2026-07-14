// Scanner: jwt_scanner (#17)

function loadJwtSecret(): string {
  const secret = process.env.JWT_SECRET
  if (!secret || typeof secret !== "string") {
    throw new Error(
      "JWT_SECRET environment variable is required and must be set to a strong, random value."
    )
  }
  if (secret.length < 32) {
    throw new Error(
      "JWT_SECRET is too short. It must be at least 32 characters of high-entropy random data."
    )
  }
  const weakValues = new Set(["secret", "changeme", "password", "jwt", "default"])
  if (weakValues.has(secret.toLowerCase())) {
    throw new Error("JWT_SECRET is set to a known weak/default value. Rotate to a strong random secret.")
  }
  return secret
}

const JWT_SECRET = loadJwtSecret()
const JWT_ALG = "HS256"
const DEFAULT_EXPIRY_SECONDS = 15 * 60 // 15 minutes (short-lived access token)
const CLOCK_SKEW_SECONDS = 30 // small tolerance for clock drift

// Minimal base64url helpers (no external dependency needed)
function base64url(str: string): string {
  return Buffer.from(str).toString("base64url")
}

function base64urlDecode(str: string): string {
  return Buffer.from(str, "base64url").toString()
}

export function signToken(payload: { userId: string; email: string; role: string }) {
  const header = base64url(JSON.stringify({ alg: JWT_ALG, typ: "JWT" }))
  const now = Math.floor(Date.now() / 1000)
  const body = base64url(
    JSON.stringify({ ...payload, iat: now, nbf: now, exp: now + DEFAULT_EXPIRY_SECONDS })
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

    // Strict algorithm allowlist — reject "none" and any other algorithm.
    if (header.alg !== JWT_ALG || (header.typ && header.typ !== "JWT")) {
      return null
    }

    const crypto = require("crypto")
    const expected = crypto
      .createHmac("sha256", JWT_SECRET)
      .update(`${parts[0]}.${parts[1]}`)
      .digest("base64url")

    // Constant-time comparison to prevent timing attacks.
    const expectedBuf = Buffer.from(expected)
    const providedBuf = Buffer.from(parts[2])
    if (expectedBuf.length !== providedBuf.length) return null
    if (!crypto.timingSafeEqual(expectedBuf, providedBuf)) return null

    const payload = JSON.parse(base64urlDecode(parts[1])) as {
      userId: string
      email: string
      role: string
      iat?: number
      exp?: number
      nbf?: number
    }

    const now = Math.floor(Date.now() / 1000)

    // exp is mandatory — reject tokens without expiration.
    if (typeof payload.exp !== "number") return null
    if (now >= payload.exp + CLOCK_SKEW_SECONDS) return null

    // nbf, if present, must not be in the future (allowing small skew).
    if (typeof payload.nbf === "number" && now + CLOCK_SKEW_SECONDS < payload.nbf) return null

    // iat, if present, must not be in the future (allowing small skew).
    if (typeof payload.iat === "number" && payload.iat > now + CLOCK_SKEW_SECONDS) return null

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