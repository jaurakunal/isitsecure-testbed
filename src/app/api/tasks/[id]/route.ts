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

  if (!task || task.length === 0 || task[0].user_id !== user.id) {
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
  if (!existing || existing.length === 0 || existing[0].user_id !== user.id) {
    return NextResponse.json({ error: "Task not found" }, { status: 404 })
  }

  const body = await request.json()
  // Prevent mass assignment of ownership fields
  const { id: _id, user_id: _uid, ...safeBody } = body

  const updated = await updateRow("tasks", params.id, safeBody)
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
  if (!existing || existing.length === 0 || existing[0].user_id !== user.id) {
    return NextResponse.json({ error: "Task not found" }, { status: 404 })
  }

  await deleteRow("tasks", params.id)
  return NextResponse.json({ deleted: true })
}