import { NextResponse } from "next/server"
import { query } from "@/lib/db"

export async function GET(request: Request) {
  const { searchParams } = new URL(request.url)
  const q = searchParams.get("q") || ""

  const tasks = await query("tasks", `title ILIKE '%${q}%'`)

  return NextResponse.json(
    {
      query: q,
      results: tasks.map((t: any) => ({ title: t.title })),
    },
    {
      headers: {
        "Content-Type": "application/json",
        "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff",
      },
    }
  )
}