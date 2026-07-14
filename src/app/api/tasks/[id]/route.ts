import { NextResponse } from "next/server"
import { getById, updateRow, deleteRow } from "@/lib/db"
import { getUserFromRequest } from "@/lib/auth"

// Allowlist of fields that may be updated via PUT to prevent mass assignment
const ALLOWED_UPDATE_FIELDS = ["title", "description", "status", "due_date", "priority"] as const

export async function GET(
  request: Request,
  { params }: { params: { id: string } }
) {
  const user = await getUserFromRequest(request)
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  }

  const task = await getById("tasks", params.id)

  if (!task || task.length === 0) {
    return NextResponse.json({ error: "Task not found" }, { status: 404 })
  }

  if (task[0].user_id !== user.id) {
    return NextResponse.json({ error: "Task not found" }, { status: 404 })
  }

  return NextResponse.json(task[0])
}

export async function PUT(
  request: Request,
  { params }: { params: { id: string } }
) {
  const user = await getUserFromRequest(request)
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  }

  const existing = await getById("tasks", params.id)
  if (!existing || existing.length === 0) {
    return NextResponse.json({ error: "Task not found" }, { status: 404 })
  }

  if (existing[0].user_id !== user.id) {
    return NextResponse.json({ error: "Task not found" }, { status: 404 })
  }

  const body = await request.json()

  // Enforce field allowlist to prevent mass assignment (e.g., user_id, is_admin)
  const sanitized: Record<string, unknown> = {}
  for (const field of ALLOWED_UPDATE_FIELDS) {
    if (field in body) {
      sanitized[field] = body[field]
    }
  }

  const updated = await updateRow("tasks", params.id, sanitized)
  return NextResponse.json(updated[0])
}

export async function DELETE(
  request: Request,
  { params }: { params: { id: string } }
) {
  const user = await getUserFromRequest(request)
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  }

  const existing = await getById("tasks", params.id)
  if (!existing || existing.length === 0) {
    return NextResponse.json({ error: "Task not found" }, { status: 404 })
  }

  if (existing[0].user_id !== user.id) {
    return NextResponse.json({ error: "Task not found" }, { status: 404 })
  }

  await deleteRow("tasks", params.id)
  return NextResponse.json({ deleted: true })
}