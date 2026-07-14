import { NextResponse } from "next/server"
import { query, updateRow, getRow } from "@/lib/db"
import { getUserFromRequest } from "@/lib/auth"

const ALLOWED_ROLES = ["user", "moderator", "admin"] as const
type Role = (typeof ALLOWED_ROLES)[number]

const UUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i

// Explicit allowlist of fields safe to return to admin clients.
// Never include password hashes, tokens, MFA secrets, or internal flags.
function serializeProfile(profile: Record<string, unknown> | null | undefined) {
  if (!profile) return null
  return {
    id: profile.id,
    email: profile.email,
    username: profile.username,
    display_name: profile.display_name,
    role: profile.role,
    created_at: profile.created_at,
    updated_at: profile.updated_at,
  }
}

async function requireAdmin(request: Request) {
  const authUser = await getUserFromRequest(request)
  if (!authUser) {
    return { error: NextResponse.json({ error: "Unauthorized" }, { status: 401 }) }
  }

  // Server-side lookup — do NOT trust client-provided claims
  const profile = await getRow("profiles", authUser.id)
  if (!profile || profile.is_admin !== true || profile.role !== "admin") {
    return { error: NextResponse.json({ error: "Forbidden" }, { status: 403 }) }
  }

  return { admin: profile }
}

export async function GET(request: Request) {
  const auth = await requireAdmin(request)
  if (auth.error) return auth.error

  const users = await query("profiles")
  const safeUsers = Array.isArray(users) ? users.map(serializeProfile) : []
  return NextResponse.json(safeUsers)
}

export async function PATCH(request: Request) {
  const auth = await requireAdmin(request)
  if (auth.error) return auth.error

  const body = await request.json().catch(() => null)
  if (!body || typeof body !== "object") {
    return NextResponse.json({ error: "Invalid request body" }, { status: 400 })
  }

  const { userId, role } = body as { userId?: unknown; role?: unknown }

  if (typeof userId !== "string" || !UUID_REGEX.test(userId)) {
    return NextResponse.json({ error: "Invalid userId" }, { status: 400 })
  }

  if (typeof role !== "string" || !ALLOWED_ROLES.includes(role as Role)) {
    return NextResponse.json({ error: "Invalid role" }, { status: 400 })
  }

  const updated = await updateRow("profiles", userId, {
    role,
    is_admin: role === "admin",
  })

  // Audit log for privileged role changes
  console.warn("[AUDIT] role_change", {
    actor: auth.admin.id,
    target: userId,
    role,
    at: new Date().toISOString(),
  })

  return NextResponse.json(serializeProfile(updated[0]))
}