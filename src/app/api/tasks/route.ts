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

  const filters: Array<{ sql: string; value: unknown }> = [
    { sql: "user_id = $1", value: user.id },
  ]
  if (status) {
    filters.push({ sql: `status = $${filters.length + 1}`, value: status })
  }

  const filterSql = filters.map((f) => f.sql).join(" AND ")
  const filterValues = filters.map((f) => f.value)
  const tasks = await query("tasks", filterSql, filterValues)

  return NextResponse.json(tasks)
}

export async function POST(request: Request) {
  const user = await getUserFromRequest(request)
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  }

  const body = await request.json()

  const task = await insertRow("tasks", {
    title: body.title,
    description: body.description,
    status: "pending",
    user_id: user.id,
  })

  return NextResponse.json(task, { status: 201 })
}