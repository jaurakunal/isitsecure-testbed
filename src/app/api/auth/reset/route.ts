import { NextResponse } from "next/server"
import { query } from "@/lib/db"
import crypto from "crypto"

export async function POST(request: Request) {
  const { email } = await request.json()

  const users = await query("profiles", `email = '${email}'`)

  // Always return the same generic response regardless of whether the
  // email exists, to prevent account enumeration.
  const genericResponse = NextResponse.json({
    message: "If an account exists for that email, a reset link has been sent.",
  })

  if (!users || users.length === 0) {
    return genericResponse
  }

  // Generate reset token (delivered only via email, never in the response).
  const resetToken = crypto.randomBytes(32).toString("hex")

  // TODO: Store a hashed version of the token server-side with a short
  // expiry and single-use semantics, then email the reset URL
  // (https://vibetasks.com/reset?token=<resetToken>) to the user's
  // verified address. Do NOT return the token in the HTTP response.
  void resetToken

  return genericResponse
}