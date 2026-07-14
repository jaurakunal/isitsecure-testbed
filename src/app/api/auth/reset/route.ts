import { NextResponse } from "next/server"
import { query } from "@/lib/db"
import crypto from "crypto"

export async function POST(request: Request) {
  const { email } = await request.json()

  // Always return the same generic response regardless of whether the
  // email exists, to prevent account enumeration.
  const genericResponse = NextResponse.json({
    message: "If an account exists for that email, a reset link has been sent.",
  })

  if (typeof email !== "string" || email.length === 0) {
    return genericResponse
  }

  // Parameterized lookup to avoid SQL injection.
  const users = await query("profiles", "email = $1", [email])

  if (!users || users.length === 0) {
    return genericResponse
  }

  const user = users[0]

  // Generate reset token (delivered only via email, never in the response).
  const resetToken = crypto.randomBytes(32).toString("hex")
  const tokenHash = crypto.createHash("sha256").update(resetToken).digest("hex")

  // Token TTL: 30 minutes.
  const expiresAt = new Date(Date.now() + 30 * 60 * 1000).toISOString()

  // Invalidate any prior outstanding tokens for this user so only the
  // latest one is redeemable (single-use semantics on redemption as well).
  await query(
    "password_reset_tokens",
    "user_id = $1 AND used_at IS NULL",
    [user.id],
    {
      op: "update",
      set: { used_at: new Date().toISOString() },
    }
  )

  // Persist a hash of the reset token bound to (user_id, expires_at).
  await query("password_reset_tokens", "", [], {
    op: "insert",
    values: {
      user_id: user.id,
      token_hash: tokenHash,
      expires_at: expiresAt,
      used_at: null,
    },
  })

  // TODO: Email the reset URL
  // (https://vibetasks.com/reset?token=<resetToken>) to the user's
  // verified address. Do NOT return the token in the HTTP response.
  void resetToken

  return genericResponse
}