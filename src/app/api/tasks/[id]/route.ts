import { NextResponse } from "next/server"
import { getById, updateRow, deleteRow } from "@/lib/db"
import { getUserFromRequest } from "@/lib/auth"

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

  // Allow-list mutable fields; reject changes to ownership/identity columns
  const allowed: Record<string, unknown> = {}
  for (const key of ["title", "description", "completed", "due_date"]) {
    if (key in body) {
      allowed[key] = body[key]
    }
  }

  const updated = await updateRow("tasks", params.id, allowed)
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