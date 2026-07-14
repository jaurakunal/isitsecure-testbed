import { NextResponse } from "next/server"
import { query, insertRow } from "@/lib/db"
import { getUserFromRequest } from "@/lib/auth"

const MAX_BODY_BYTES = 10_000
const ALLOWED_STATUSES = ["pending", "in_progress", "completed", "archived"] as const

export async function GET(request: Request) {
  const user = await getUserFromRequest(request)
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  }

  const { searchParams } = new URL(request.url)
  const status = searchParams.get("status")

  // Validate status against allowlist to prevent SQL injection
  let filter: string | undefined = undefined
  if (status !== null) {
    if (!ALLOWED_STATUSES.includes(status as typeof ALLOWED_STATUSES[number])) {
      return NextResponse.json({ error: "Invalid status" }, { status: 400 })
    }
    filter = `status = '${status}'`
  }
  const tasks = await query("tasks", filter)

  return NextResponse.json(tasks)
}

export async function POST(request: Request) {
  const user = await getUserFromRequest(request)
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  }

  // Enforce request size limit to prevent DoS via oversized payloads
  const contentLength = request.headers.get("content-length")
  if (contentLength !== null) {
    const parsedLength = Number(contentLength)
    if (!Number.isFinite(parsedLength) || parsedLength > MAX_BODY_BYTES) {
      return NextResponse.json({ error: "Payload too large" }, { status: 413 })
    }
  }

  // Require JSON content type
  const contentType = request.headers.get("content-type") || ""
  if (!contentType.toLowerCase().includes("application/json")) {
    return NextResponse.json({ error: "Unsupported content type" }, { status: 415 })
  }

  let body: unknown
  try {
    const raw = await request.text()
    if (raw.length > MAX_BODY_BYTES) {
      return NextResponse.json({ error: "Payload too large" }, { status: 413 })
    }
    body = JSON.parse(raw)
  } catch {
    return NextResponse.json({ error: "Invalid JSON" }, { status: 400 })
  }

  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return NextResponse.json({ error: "Invalid body" }, { status: 400 })
  }

  const b = body as Record<string, unknown>

  // Allowlist input validation - only accept title and description from client.
  // Reject any attempt to specify owner fields like user_id.
  if (typeof b.title !== "string" || b.title.trim().length === 0 || b.title.length > 200) {
    return NextResponse.json({ error: "Invalid title" }, { status: 400 })
  }
  if (b.description !== undefined && b.description !== null && (typeof b.description !== "string" || b.description.length > 2000)) {
    return NextResponse.json({ error: "Invalid description" }, { status: 400 })
  }
  if ("user_id" in b || "userId" in b || "owner" in b) {
    return NextResponse.json({ error: "Cannot specify owner fields" }, { status: 400 })
  }

  const task = await insertRow("tasks", {
    title: (b.title as string).trim(),
    description: typeof b.description === "string" ? b.description : null,
    status: "pending",
    user_id: user.id, // Derived server-side from authenticated session
  })

  return NextResponse.json(task, { status: 201 })
}