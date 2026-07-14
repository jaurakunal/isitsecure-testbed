import { NextResponse } from "next/server"
import { cookies, headers } from "next/headers"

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

// Authenticate the caller before any resolver runs.
// Returns a user object on success or null when unauthenticated.
async function getUserFromRequest(request: Request): Promise<{ id: string; role: string } | null> {
  try {
    // Prefer Authorization: Bearer <token>
    const authHeader = request.headers.get("authorization") || ""
    const bearer = authHeader.toLowerCase().startsWith("bearer ")
      ? authHeader.slice(7).trim()
      : null

    // Fallback to session cookie
    const cookieStore = cookies()
    const sessionToken = cookieStore.get("session")?.value ?? null

    const token = bearer ?? sessionToken
    if (!token) return null

    // NOTE: Replace this with real session/JWT verification against your auth store.
    // For now we require a non-empty token; downstream verification must occur here.
    const user = await verifySessionToken(token)
    return user
  } catch {
    return null
  }
}

// Placeholder for real token verification. Must be implemented against the
// application's auth provider (JWT verify, DB session lookup, etc.).
async function verifySessionToken(
  _token: string
): Promise<{ id: string; role: string } | null> {
  // Intentionally returns null until wired to real auth. This ensures the
  // endpoint fails closed rather than exposing resolvers to anonymous callers.
  return null
}

export async function POST(request: Request) {
  // Enforce authentication before any GraphQL processing.
  const user = await getUserFromRequest(request)
  if (!user) {
    return NextResponse.json(
      { errors: [{ message: "Unauthorized" }] },
      { status: 401 }
    )
  }

  const { query: gqlQuery, variables } = await request.json()

  // Disable introspection in production. In non-production, restrict it to
  // authenticated callers (already enforced above).
  const introspectionRequested =
    typeof gqlQuery === "string" &&
    (gqlQuery.includes("__schema") || gqlQuery.includes("__type"))

  if (introspectionRequested) {
    if (process.env.NODE_ENV === "production") {
      return NextResponse.json(
        { errors: [{ message: "GraphQL introspection is disabled" }] },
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

  // TODO: Add query depth/complexity limits and per-field authorization
  // in resolvers before wiring real data access.
  return NextResponse.json({
    data: { message: "GraphQL endpoint active" },
  })
}