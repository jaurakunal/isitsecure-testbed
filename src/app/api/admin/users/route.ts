import { NextResponse } from "next/server"
import { query, updateRow } from "@/lib/db"
import { getUserFromRequest } from "@/lib/auth"

const SAFE_USER_FIELDS = ["id", "email", "display_name", "role", "is_admin", "created_at"] as const

type SafeUser = {
  id?: unknown
  email?: unknown
  display_name?: unknown
  role?: unknown
  is_admin?: unknown
  created_at?: unknown
}

function pickSafeFields(user: Record<string, unknown>): SafeUser {
  const safe: SafeUser = {}
  for (const key of SAFE_USER_FIELDS) {
    if (key in user) {
      safe[key] = user[key]
    }
  }
  return safe
}

async function requireAdmin(request: Request) {
  const user = await getUserFromRequest(request)
  if (!user) {
    return { error: NextResponse.json({ error: "Unauthorized" }, { status: 401 }) }
  }
  if (!user.is_admin && user.role !== "admin") {
    return { error: NextResponse.json({ error: "Forbidden" }, { status: 403 }) }
  }
  return { user }
}

export async function GET(request: Request) {
  const auth = await requireAdmin(request)
  if (auth.error) return auth.error

  const users = await query("profiles")
  const safeUsers = Array.isArray(users)
    ? users.map((u: Record<string, unknown>) => pickSafeFields(u))
    : []

  return NextResponse.json(safeUsers)
}

export async function PATCH(request: Request) {
  const auth = await requireAdmin(request)
  if (auth.error) return auth.error

  const body = await request.json()
  const { userId, role } = body

  const updated = await updateRow("profiles", userId, { role, is_admin: role === "admin" })

  return NextResponse.json(pickSafeFields(updated[0] as Record<string, unknown>))
}