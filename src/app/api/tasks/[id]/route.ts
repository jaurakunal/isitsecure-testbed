import { NextResponse } from "next/server"
import { sql } from "@/lib/db"
import { getUserFromRequest } from "@/lib/auth"

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

// Allowlist of columns clients are permitted to update on tasks
const UPDATABLE_COLUMNS = ["title", "description", "status", "due_date", "completed"] as const
type UpdatableColumn = (typeof UPDATABLE_COLUMNS)[number]

function isValidId(id: string): boolean {
  return typeof id === "string" && UUID_RE.test(id)
}

export async function GET(
  request: Request,
  { params }: { params: { id: string } }
) {
  const user = await getUserFromRequest(request)
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  }

  if (!isValidId(params.id)) {
    return NextResponse.json({ error: "Invalid task id" }, { status: 400 })
  }

  const task = await sql`
    SELECT * FROM tasks
    WHERE id = ${params.id} AND user_id = ${user.id}
    LIMIT 1
  `

  if (!task || task.length === 0) {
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

  if (!isValidId(params.id)) {
    return NextResponse.json({ error: "Invalid task id" }, { status: 400 })
  }

  const body = await request.json()
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return NextResponse.json({ error: "Invalid body" }, { status: 400 })
  }

  // Filter to the allowlist so arbitrary body keys can never become column names
  const safeUpdate: Partial<Record<UpdatableColumn, unknown>> = {}
  for (const key of UPDATABLE_COLUMNS) {
    if (Object.prototype.hasOwnProperty.call(body, key)) {
      safeUpdate[key] = body[key]
    }
  }

  if (Object.keys(safeUpdate).length === 0) {
    return NextResponse.json({ error: "No updatable fields provided" }, { status: 400 })
  }

  // postgres.js supports safe partial updates via sql(obj, ...allowedKeys)
  const updated = await sql`
    UPDATE tasks
    SET ${sql(safeUpdate, ...(Object.keys(safeUpdate) as UpdatableColumn[]))}
    WHERE id = ${params.id} AND user_id = ${user.id}
    RETURNING *
  `

  if (!updated || updated.length === 0) {
    return NextResponse.json({ error: "Task not found" }, { status: 404 })
  }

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

  if (!isValidId(params.id)) {
    return NextResponse.json({ error: "Invalid task id" }, { status: 400 })
  }

  const result = await sql`
    DELETE FROM tasks
    WHERE id = ${params.id} AND user_id = ${user.id}
    RETURNING id
  `

  if (!result || result.length === 0) {
    return NextResponse.json({ error: "Task not found" }, { status: 404 })
  }

  return NextResponse.json({ deleted: true })
}