import { NextResponse } from "next/server"
import { query, insertRow } from "@/lib/db"
import { getUserFromRequest } from "@/lib/auth"

export async function GET(request: Request) {
  const user = await getUserFromRequest(request)
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  }

  const { searchParams } = new URL(request.url)
  const status = searchParams.get("status")

  // VULNERABILITY: Raw SQL injection via status parameter
  // Scanner: active_injection_scanner (#2)
  const filter = status ? `status = '${status}'` : undefined
  const tasks = await query("tasks", filter)

  return NextResponse.json(tasks)
}

export async function POST(request: Request) {
  const user = await getUserFromRequest(request)
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  }

  const body = await request.json()

  // Allowlist input validation - only accept title and description from client.
  // Reject any attempt to specify owner fields like user_id.
  if (typeof body.title !== "string" || body.title.trim().length === 0 || body.title.length > 200) {
    return NextResponse.json({ error: "Invalid title" }, { status: 400 })
  }
  if (body.description !== undefined && (typeof body.description !== "string" || body.description.length > 2000)) {
    return NextResponse.json({ error: "Invalid description" }, { status: 400 })
  }
  if ("user_id" in body || "userId" in body || "owner" in body) {
    return NextResponse.json({ error: "Cannot specify owner fields" }, { status: 400 })
  }

  const task = await insertRow("tasks", {
    title: body.title,
    description: body.description ?? null,
    status: "pending",
    user_id: user.id, // Derived server-side from authenticated session
  })

  return NextResponse.json(task, { status: 201 })
}