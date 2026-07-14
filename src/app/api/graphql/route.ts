import { NextResponse } from "next/server"
import { cookies } from "next/headers"
import jwt from "jsonwebtoken"

// GraphQL schema definition
const SCHEMA = `
  type Query {
    tasks(userId: ID): [Task]
    users: [User]
    task(id: ID!): Task
  }

  type Mutation {
    createTask(title: String!, userId: ID!): Task
    deleteTask(id: ID!): Boolean
  }

  type Task {
    id: ID!
    title: String
    description: String
    user: User
  }

  type User {
    id: ID!
    email: String
    tasks: [Task]
    role: String
  }
`

const JWT_SECRET = process.env.JWT_SECRET
const MAX_QUERY_DEPTH = 6
const MAX_QUERY_LENGTH = 4000

type SessionUser = { id: string; role?: string; email?: string }

async function getUserFromRequest(request: Request): Promise<SessionUser | null> {
  if (!JWT_SECRET) return null

  // Try Authorization: Bearer <token>
  const authHeader = request.headers.get("authorization")
  let token: string | undefined
  if (authHeader?.toLowerCase().startsWith("bearer ")) {
    token = authHeader.slice(7).trim()
  }

  // Fallback to session cookie
  if (!token) {
    try {
      const cookieStore = cookies()
      token = cookieStore.get("session")?.value ?? cookieStore.get("token")?.value
    } catch {
      // ignore
    }
  }

  if (!token) return null

  try {
    const decoded = jwt.verify(token, JWT_SECRET, { algorithms: ["HS256"] }) as
      | (SessionUser & { sub?: string })
      | string
    if (typeof decoded === "string") return null
    const id = decoded.id ?? decoded.sub
    if (!id) return null
    return { id: String(id), role: decoded.role, email: decoded.email }
  } catch {
    return null
  }
}

function computeQueryDepth(query: string): number {
  let depth = 0
  let maxDepth = 0
  for (const ch of query) {
    if (ch === "{") {
      depth++
      if (depth > maxDepth) maxDepth = depth
    } else if (ch === "}") {
      depth--
    }
  }
  return maxDepth
}

function unauthorized() {
  return NextResponse.json(
    { errors: [{ message: "Unauthorized" }] },
    { status: 401 }
  )
}

export async function POST(request: Request) {
  // Require authentication before executing any operation
  const user = await getUserFromRequest(request)
  if (!user) {
    return unauthorized()
  }

  const body = await request.json().catch(() => null)
  if (!body || typeof body.query !== "string") {
    return NextResponse.json(
      { errors: [{ message: "Invalid request" }] },
      { status: 400 }
    )
  }

  const { query: gqlQuery, variables: _variables } = body as {
    query: string
    variables?: Record<string, unknown>
  }

  // Enforce query length and depth limits
  if (gqlQuery.length > MAX_QUERY_LENGTH) {
    return NextResponse.json(
      { errors: [{ message: "Query too large" }] },
      { status: 400 }
    )
  }
  if (computeQueryDepth(gqlQuery) > MAX_QUERY_DEPTH) {
    return NextResponse.json(
      { errors: [{ message: "Query exceeds maximum allowed depth" }] },
      { status: 400 }
    )
  }

  // Introspection: disabled in production, admin-only otherwise
  if (gqlQuery.includes("__schema") || gqlQuery.includes("__type")) {
    if (process.env.NODE_ENV === "production" || user.role !== "admin") {
      return NextResponse.json(
        { errors: [{ message: "Introspection is disabled" }] },
        { status: 403 }
      )
    }
    return NextResponse.json({
      data: {
        __schema: {
          types: [
            { name: "Query", fields: ["tasks", "users", "task"] },
            { name: "Mutation", fields: ["createTask", "deleteTask"] },
            { name: "Task", fields: ["id", "title", "description", "user"] },
            { name: "User", fields: ["id", "email", "tasks", "role"] },
          ],
        },
      },
    })
  }

  // Admin-only fields (e.g. listing all users)
  if (/\busers\b/.test(gqlQuery) && user.role !== "admin") {
    return NextResponse.json(
      { errors: [{ message: "Forbidden" }] },
      { status: 403 }
    )
  }

  // NOTE: Owner-scoped fields (tasks, task, createTask, deleteTask) must derive
  // userId from `user.id` — never trust a client-supplied userId. Ownership
  // checks (WHERE user_id = user.id) must be enforced in the resolvers/DB layer.
  return NextResponse.json({
    data: { message: "GraphQL endpoint active", viewerId: user.id },
  })
}