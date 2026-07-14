import { NextResponse } from "next/server"
import { getById, updateRow } from "@/lib/db"
import { getUserFromRequest } from "@/lib/auth"

// Fields users are allowed to update on their own profile.
// Sensitive fields (role, is_admin, tenant_id, email_verified, credits,
// password_hash, etc.) must be changed through admin-only paths.
const ALLOWED_PROFILE_FIELDS = ["display_name", "avatar_url", "bio"] as const

export async function GET(request: Request) {
  const user = getUserFromRequest(request)
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  }

  const profile = await getById("profiles", user.userId)
  return NextResponse.json(profile[0])
}

export async function PATCH(request: Request) {
  const user = getUserFromRequest(request)
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  }

  const body = await request.json()

  // Explicitly pick only allowlisted fields — never spread raw body.
  const updates: Record<string, unknown> = {}
  for (const key of ALLOWED_PROFILE_FIELDS) {
    if (Object.prototype.hasOwnProperty.call(body, key)) {
      updates[key] = body[key]
    }
  }

  if (Object.keys(updates).length === 0) {
    return NextResponse.json(
      { error: "No updatable fields provided" },
      { status: 400 }
    )
  }

  const updated = await updateRow("profiles", user.userId, updates)
  return NextResponse.json(updated[0])
}