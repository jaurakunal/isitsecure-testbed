import { NextResponse } from "next/server"
import { getById, updateRow } from "@/lib/db"
import { getUserFromRequest } from "@/lib/auth"

// Allowlist of profile fields that a user is permitted to update on themselves.
// Any other field (role, is_admin, tenant_id, email_verified, etc.) is ignored
// to prevent mass-assignment privilege escalation.
const ALLOWED_PROFILE_FIELDS = ["display_name", "avatar_url", "bio"] as const

type AllowedField = (typeof ALLOWED_PROFILE_FIELDS)[number]

function pickAllowedFields(body: unknown): Partial<Record<AllowedField, unknown>> {
  const result: Partial<Record<AllowedField, unknown>> = {}
  if (!body || typeof body !== "object") {
    return result
  }
  const input = body as Record<string, unknown>
  for (const field of ALLOWED_PROFILE_FIELDS) {
    if (Object.prototype.hasOwnProperty.call(input, field)) {
      result[field] = input[field]
    }
  }
  return result
}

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

  // Only permit a small, explicit allowlist of fields. This prevents callers
  // from escalating privileges via fields like role, is_admin, tenant_id, etc.
  const safeUpdate = pickAllowedFields(body)

  if (Object.keys(safeUpdate).length === 0) {
    return NextResponse.json(
      { error: "No updatable fields provided" },
      { status: 400 },
    )
  }

  const updated = await updateRow("profiles", user.userId, safeUpdate)
  return NextResponse.json(updated[0])
}