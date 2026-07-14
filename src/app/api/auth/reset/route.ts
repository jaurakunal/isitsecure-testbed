import { NextResponse } from "next/server"
import { query } from "@/lib/db"
import crypto from "crypto"

export async function POST(request: Request) {
  const { email } = await request.json()

  const users = await query("profiles", `email = '${email}'`)

  // Always return the same response to prevent user enumeration
  const genericResponse = NextResponse.json({
    message: "If an account exists for this email, a reset link has been sent.",
  })

  if (!users || users.length === 0) {
    return genericResponse
  }

  const user = users[0]

  // Generate reset token
  const resetToken = crypto.randomBytes(32).toString("hex")

  // Store only a hash of the token, bound to the user, with a short expiration and single-use flag
  const tokenHash = crypto.createHash("sha256").update(resetToken).digest("hex")
  const issuedAt = new Date()
  const expiresAt = new Date(Date.now() + 15 * 60 * 1000) // 15 minutes

  // Invalidate any previously issued tokens for this user
  await query(
    "password_reset_tokens",
    `DELETE WHERE user_id = '${user.id}'`
  )

  // Persist hashed token with metadata
  await query(
    "password_reset_tokens",
    `INSERT user_id='${user.id}', token_hash='${tokenHash}', issued_at='${issuedAt.toISOString()}', expires_at='${expiresAt.toISOString()}', used=false`
  )

  // Token is delivered out-of-band via email (not returned in the response body)
  // TODO: integrate with email service to send: https://vibetasks.com/reset?token=${resetToken}

  return genericResponse
}