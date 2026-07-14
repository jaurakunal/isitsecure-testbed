import { NextResponse } from "next/server"
import { getById, updateRow, deleteRow } from "@/lib/db"
import { getUserFromRequest } from "@/lib/auth"

async function getOwnedTask(id: string, userId: string) {
  const task = await getById("tasks", id)
  if (!task || task.length === 0) return null
  if (task[0].user_id !== userId) return null
  return task[0]
}

export async function GET(
  request: Request,
  { params }: { params: { id: string } }
) {
  const user = await getUserFromRequest(request)
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  }

  const task = await getOwnedTask(params.id, user.id)
  if (!task) {
    return NextResponse.json({ error: "Task not found" }, { status: 404 })
  }

  return NextResponse.json(task)
}

export async function PUT(
  request: Request,
  { params }: { params: { id: string } }
) {
  const user = await getUserFromRequest(request)
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  }

  const existing = await getOwnedTask(params.id, user.id)
  if (!existing) {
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

  const existing = await getOwnedTask(params.id, user.id)
  if (!existing) {
    return NextResponse.json({ error: "Task not found" }, { status: 404 })
  }

  await deleteRow("tasks", params.id)
  return NextResponse.json({ deleted: true })
}