import { NextResponse } from "next/server"
import { query } from "@/lib/db"
import crypto from "crypto"

export async function POST(request: Request) {
  const { email } = await request.json()

  const users = await query("profiles", `email = '${email}'`)

  // Generate and (in a real implementation) email the reset token only to
  // the address on file. Never return it in the HTTP response.
  if (users && users.length > 0) {
    const resetToken = crypto.randomBytes(32).toString("hex")
    // TODO: persist hashed token with short expiry + single-use semantics,
    // then deliver the reset URL to the user's email out-of-band.
    void resetToken
  }

  // Return a generic response for both known and unknown emails to prevent
  // account enumeration.
  return NextResponse.json({
    message: "If an account exists for this email, a reset link has been sent.",
  })
}