import { NextResponse } from "next/server"
import { query, updateRow } from "@/lib/db"
import { createServerClient } from "@supabase/ssr"
import { cookies } from "next/headers"

// Safe columns to expose to the admin UI — never include password hashes,
// tokens, or other internal/secret fields.
const ADMIN_USER_COLUMNS = ["id", "email", "role", "is_admin", "created_at", "updated_at"]

async function requireAdmin() {
  const cookieStore = cookies()
  const supabase = createServerClient(
    process.env.NEXT_PUBLIC_SUPABASE_URL!,
    process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!,
    {
      cookies: {
        get(name: string) {
          return cookieStore.get(name)?.value
        },
        set() {},
        remove() {},
      },
    }
  )

  const {
    data: { user },
    error,
  } = await supabase.auth.getUser()

  if (error || !user) {
    return { error: NextResponse.json({ error: "Unauthorized" }, { status: 401 }) }
  }

  // Verify admin role from server-side profile record, not from request/user metadata.
  const profiles = await query("profiles", { id: user.id })
  const profile = Array.isArray(profiles) ? profiles[0] : profiles

  if (!profile || (profile.role !== "admin" && profile.is_admin !== true)) {
    return { error: NextResponse.json({ error: "Forbidden" }, { status: 403 }) }
  }

  return { user, profile }
}

export async function GET(request: Request) {
  const auth = await requireAdmin()
  if ("error" in auth) return auth.error

  const users = await query("profiles", undefined, { columns: ADMIN_USER_COLUMNS })

  // Defensive: strip any unexpected sensitive fields in case the db helper
  // ignores the column projection.
  const sanitized = Array.isArray(users)
    ? users.map((u: Record<string, unknown>) => {
        const safe: Record<string, unknown> = {}
        for (const col of ADMIN_USER_COLUMNS) {
          if (col in u) safe[col] = u[col]
        }
        return safe
      })
    : users

  return NextResponse.json(sanitized)
}

export async function PATCH(request: Request) {
  const auth = await requireAdmin()
  if ("error" in auth) return auth.error

  const body = await request.json()
  const { userId, role } = body

  if (!userId || typeof role !== "string") {
    return NextResponse.json({ error: "Invalid request" }, { status: 400 })
  }

  const updated = await updateRow("profiles", userId, { role, is_admin: role === "admin" })

  return NextResponse.json(updated[0])
}