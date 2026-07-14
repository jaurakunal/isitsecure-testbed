import { NextResponse } from "next/server"
import { query } from "@/lib/db"

export async function GET(request: Request) {
  const { searchParams } = new URL(request.url)
  const q = searchParams.get("q") || ""

  const tasks = await query("tasks", `title ILIKE $1`, [`%${q}%`])

  return NextResponse.json({ q, tasks })
}