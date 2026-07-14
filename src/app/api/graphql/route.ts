import { NextResponse } from "next/server"

// Schema hardened against IDOR:
// - `tasks` no longer accepts a client-supplied userId; resolver must derive
//   the current user from the session and scope results accordingly.
// - `createTask` no longer accepts userId; resolver must set it from session.
// - `task(id)` and `deleteTask(id)` remain by id, but resolvers MUST enforce
//   ownership checks (verify the task's userId matches the session user)
//   before returning or mutating.
// - The general `users` query is removed to avoid enumerating other users.
// - The `User.tasks` field is removed to prevent traversal to other users' tasks.

const SCHEMA = `
  type Query {
    tasks: [Task]
    me: User
    task(id: ID!): Task
  }

  type Mutation {
    createTask(title: String!): Task
    deleteTask(id: ID!): Boolean
  }

  type Task {
    id: ID!
    title: String
    description: String
  }

  type User {
    id: ID!
    email: String
    role: String
  }
`

export async function POST(request: Request) {
  const { query: gqlQuery, variables } = await request.json()

  // Introspection disabled to reduce schema disclosure
  if (gqlQuery?.includes("__schema") || gqlQuery?.includes("__type")) {
    return NextResponse.json(
      { errors: [{ message: "GraphQL introspection is disabled" }] },
      { status: 400 }
    )
  }

  // NOTE: Resolvers implementing this schema must:
  //  - Authenticate the request and derive userId from the session.
  //  - Scope `tasks` to session user only.
  //  - For `task(id)` and `deleteTask(id)`, load the task and verify
  //    task.userId === session.userId before returning or deleting.
  return NextResponse.json({
    data: { message: "GraphQL endpoint active" },
  })
}