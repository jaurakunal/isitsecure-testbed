import { NextResponse } from "next/server"
import { query, updateRow } from "@/lib/db"
import { getUserFromRequest } from "@/lib/auth"

const ALLOWED_ROLES = ["user", "moderator", "admin"] as const
type Role = (typeof ALLOWED_ROLES)[number]

function isAllowedRole(value: unknown): value is Role {
  return typeof value === "string" && (ALLOWED_ROLES as readonly string[]).includes(value)
}

function sanitizeUser(user: any) {
  if (!user) return null
  return {
    id: user.id,
    email: user.email,
    role: user.role,
    is_admin: user.is_admin,
  }
}

export async function GET(request: Request) {
  const currentUser = await getUserFromRequest(request)
  if (!currentUser) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  }
  if (!currentUser.is_admin) {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 })
  }

  const users = await query("profiles")
  const safeUsers = Array.isArray(users) ? users.map(sanitizeUser) : users

  return NextResponse.json(safeUsers)
}

export async function PATCH(request: Request) {
  const currentUser = await getUserFromRequest(request)
  if (!currentUser) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  }
  if (!currentUser.is_admin) {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 })
  }

  let body: any
  try {
    body = await request.json()
  } catch {
    return NextResponse.json({ error: "Invalid JSON body" }, { status: 400 })
  }

  const { userId, role } = body ?? {}

  if (!userId || typeof userId !== "string") {
    return NextResponse.json({ error: "Invalid userId" }, { status: 400 })
  }

  if (!isAllowedRole(role)) {
    return NextResponse.json(
      { error: `Invalid role. Allowed values: ${ALLOWED_ROLES.join(", ")}` },
      { status: 400 },
    )
  }

  // Prevent admins from modifying their own role (avoid self-lockout and
  // reduce risk of a compromised admin session silently changing its own state).
  if (String(currentUser.id) === String(userId)) {
    return NextResponse.json(
      { error: "Admins cannot modify their own role" },
      { status: 403 },
    )
  }

  const validatedRole: Role = role
  const isAdmin = validatedRole === "admin"

  // Audit log for privilege changes
  console.info(
    `[audit] role_change actor=${currentUser.id} target=${userId} new_role=${validatedRole} is_admin=${isAdmin}`,
  )

  const updated = await updateRow("profiles", userId, {
    role: validatedRole,
    is_admin: isAdmin,
  })

  if (!updated || (Array.isArray(updated) && updated.length === 0)) {
    return NextResponse.json({ error: "User not found" }, { status: 404 })
  }

  return NextResponse.json(sanitizeUser(Array.isArray(updated) ? updated[0] : updated))
}