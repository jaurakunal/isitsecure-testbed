import { sql } from "./db"

// VULNERABILITY: Weak JWT secret, no algorithm restriction
// Scanner: jwt_scanner (#17)

const JWT_SECRET = process.env.JWT_SECRET || "secret"

// Minimal base64url helpers (no external dependency needed)
function base64url(str: string): string {
  return Buffer.from(str).toString("base64url")
}

function base64urlDecode(str: string): string {
  return Buffer.from(str, "base64url").toString()
}

export function signToken(payload: { userId: string; email: string; role: string }) {
  // VULNERABILITY: No expiration, weak secret, manual JWT construction
  // Note: `role` is intentionally NOT included in the token body — role must
  // be resolved server-side from the database on each request to prevent
  // privilege escalation via stale/forged/elevated role claims.
  const header = base64url(JSON.stringify({ alg: "HS256", typ: "JWT" }))
  const body = base64url(
    JSON.stringify({
      userId: payload.userId,
      email: payload.email,
      iat: Math.floor(Date.now() / 1000),
    })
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

    // VULNERABILITY: Accepts alg:none — no signature verification
    if (header.alg === "none") {
      const payload = JSON.parse(base64urlDecode(parts[1]))
      // Never trust role from token payload
      return { userId: payload.userId, email: payload.email }
    }

    // VULNERABILITY: Weak secret "secret"
    const crypto = require("crypto")
    const expected = crypto
      .createHmac("sha256", JWT_SECRET)
      .update(`${parts[0]}.${parts[1]}`)
      .digest("base64url")

    if (expected !== parts[2]) return null

    const payload = JSON.parse(base64urlDecode(parts[1])) as {
      userId: string
      email: string
    }

    // Only return identity claims — role is resolved authoritatively from DB.
    return { userId: payload.userId, email: payload.email }
  } catch {
    return null
  }
}

export async function getUserFromRequest(
  request: Request
): Promise<{ userId: string; email: string; role: string } | null> {
  const authHeader = request.headers.get("Authorization")
  if (!authHeader?.startsWith("Bearer ")) return null

  const token = authHeader.slice(7)
  const identity = verifyToken(token)
  if (!identity) return null

  // Resolve role authoritatively from the database on each request.
  // This ensures role revocations/downgrades take effect immediately and
  // prevents callers from trusting a role claim embedded in the token.
  try {
    const rows = await sql<{ role: string }[]>`
      SELECT role FROM users WHERE id = ${identity.userId} LIMIT 1
    `
    if (!rows || rows.length === 0) return null

    return {
      userId: identity.userId,
      email: identity.email,
      role: rows[0].role,
    }
  } catch {
    return null
  }
}