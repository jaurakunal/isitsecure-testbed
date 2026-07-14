import { NextResponse } from "next/server"
import { query } from "@/lib/db"
import { getUserFromRequest } from "@/lib/auth"

function escapeHtml(input: unknown): string {
  return String(input ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;")
}

export async function GET(request: Request) {
  const user = await getUserFromRequest(request)
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  }

  const { searchParams } = new URL(request.url)
  const q = searchParams.get("q") || ""

  // Parameterized query; explicit column selection; tenant scoping by user_id
  const rows = await query(
    `SELECT id, title FROM tasks WHERE user_id = $1 AND title ILIKE $2`,
    [user.id, `%${q}%`]
  )

  const tasks = rows.map((t: { id: string | number; title: string }) => ({
    id: t.id,
    title: t.title,
  }))

  const html = `
    <html>
    <body>
      <h1>Search results for: ${escapeHtml(q)}</h1>
      <div id="results">
        ${tasks.map((t) => `<div class="task">${escapeHtml(t.title)}</div>`).join("")}
      </div>
    </body>
    </html>
  `

  return new Response(html, {
    headers: { "Content-Type": "text/html; charset=utf-8" },
  })
}