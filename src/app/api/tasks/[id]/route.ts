import { NextResponse } from "next/server"
import { getById, updateRow, deleteRow } from "@/lib/db"
import { getUserFromRequest } from "@/lib/auth"

// Allowlist of fields that may be updated via PUT to prevent mass assignment
const ALLOWED_UPDATE_FIELDS = ["title", "description", "status", "due_date", "priority"] as const

// Shared guard: authenticates the request and authorizes access to the task.
// Returns either a NextResponse to short-circuit, or the authenticated user + task.
async function authorizeTaskAccess(request: Request, taskId: string) {
  const user = await getUserFromRequest(request)
  if (!user) {
    return { response: NextResponse.json({ error: "Unauthorized" }, { status: 401 }) }
  }

  const task = await getById("tasks", taskId)
  if (!task || task.length === 0) {
    return { response: NextResponse.json({ error: "Task not found" }, { status: 404 }) }
  }

  if (task[0].user_id !== user.id) {
    // Do not disclose existence of resources owned by other users
    return { response: NextResponse.json({ error: "Task not found" }, { status: 404 }) }
  }

  return { user, task: task[0] }
}

export async function GET(
  request: Request,
  { params }: { params: { id: string } }
) {
  const guard = await authorizeTaskAccess(request, params.id)
  if ("response" in guard) return guard.response

  return NextResponse.json(guard.task)
}

export async function PUT(
  request: Request,
  { params }: { params: { id: string } }
) {
  const guard = await authorizeTaskAccess(request, params.id)
  if ("response" in guard) return guard.response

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
  const guard = await authorizeTaskAccess(request, params.id)
  if ("response" in guard) return guard.response

  await deleteRow("tasks", params.id)
  return NextResponse.json({ deleted: true })
}