import { NextResponse } from "next/server"
import { sql } from "@/lib/db"
import { getUserFromRequest } from "@/lib/auth"

export async function GET(request: Request) {
  const user = await getUserFromRequest(request)
  if (!user) {
    return NextResponse.json(
      { error: "Unauthorized" },
      {
        status: 401,
        headers: {
          "Content-Type": "application/json",
          "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
          "X-Content-Type-Options": "nosniff",
        },
      }
    )
  }

  const { searchParams } = new URL(request.url)
  const q = searchParams.get("q") || ""

  // Escape LIKE metacharacters so user input can't act as wildcards,
  // then bind the value as a parameter (never interpolated into SQL).
  const escaped = q.replace(/\\/g, "\\\\").replace(/%/g, "\\%").replace(/_/g, "\\_")
  const pattern = `%${escaped}%`

  const tasks = await sql`
    SELECT title
    FROM tasks
    WHERE user_id = ${user.id}
      AND title ILIKE ${pattern} ESCAPE '\\'
  `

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