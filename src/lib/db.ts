import postgres from "postgres"

// VULNERABILITY: Raw SQL concatenation helper used by many routes
// Scanner: llm_code_reviewer via import_graph_centrality (#53)
// Scanner: injection_analyzer (#54)

// In-memory store for standalone mode (no Postgres required)
const SEED_DATA: Record<string, any[]> = {
  profiles: [
    { id: "11111111-1111-1111-1111-111111111111", email: "admin@vibetasks.com", display_name: "Admin", role: "admin", is_admin: true, avatar_url: null, created_at: new Date().toISOString() },
    { id: "22222222-2222-2222-2222-222222222222", email: "alice@example.com", display_name: "Alice", role: "user", is_admin: false, avatar_url: null, created_at: new Date().toISOString() },
    { id: "33333333-3333-3333-3333-333333333333", email: "bob@example.com", display_name: "Bob", role: "user", is_admin: false, avatar_url: null, created_at: new Date().toISOString() },
  ],
  tasks: [
    { id: "aaaa1111-aaaa-aaaa-aaaa-aaaaaaaaaaaa", user_id: "22222222-2222-2222-2222-222222222222", title: "Fix landing page", description: "The hero section is broken", status: "pending", priority: 1, created_at: new Date().toISOString() },
    { id: "aaaa2222-aaaa-aaaa-aaaa-aaaaaaaaaaaa", user_id: "22222222-2222-2222-2222-222222222222", title: "Add dark mode", description: "Users keep asking for it", status: "in_progress", priority: 2, created_at: new Date().toISOString() },
    { id: "bbbb1111-bbbb-bbbb-bbbb-bbbbbbbbbbbb", user_id: "33333333-3333-3333-3333-333333333333", title: "Deploy to Vercel", description: "Bob's private task", status: "pending", priority: 0, created_at: new Date().toISOString() },
  ],
  credits: [
    { id: "cccc1111-cccc-cccc-cccc-cccccccccccc", user_id: "22222222-2222-2222-2222-222222222222", balance: 100, last_redeemed_at: null },
    { id: "cccc2222-cccc-cccc-cccc-cccccccccccc", user_id: "33333333-3333-3333-3333-333333333333", balance: 50, last_redeemed_at: null },
  ],
  settings: [
    { id: "dddd1111-dddd-dddd-dddd-dddddddddddd", user_id: "22222222-2222-2222-2222-222222222222", preferences: {}, notifications_enabled: true },
  ],
  orders: [],
}

const memDb: Record<string, any[]> = JSON.parse(JSON.stringify(SEED_DATA))

const USE_MEMORY = !process.env.DATABASE_URL

// Only connect to Postgres if DATABASE_URL is set
const sql = USE_MEMORY ? null : postgres(process.env.DATABASE_URL!)

// Allow-list of tables that helpers may touch. Any table name coming from
// a caller is validated against this list before being embedded (via the
// postgres.js identifier helper) into a query.
const ALLOWED_TABLES = new Set([
  "profiles",
  "tasks",
  "credits",
  "settings",
  "orders",
])

// Per-table allow-list of columns. Any column identifier coming from a
// caller (filters, insert/update data) must be validated against this
// list before being embedded into a query. This prevents identifier
// injection and mass-assignment.
const ALLOWED_COLUMNS: Record<string, Set<string>> = {
  profiles: new Set([
    "id", "email", "display_name", "role", "is_admin", "avatar_url", "created_at",
  ]),
  tasks: new Set([
    "id", "user_id", "title", "description", "status", "priority", "created_at",
  ]),
  credits: new Set([
    "id", "user_id", "balance", "last_redeemed_at",
  ]),
  settings: new Set([
    "id", "user_id", "preferences", "notifications_enabled",
  ]),
  orders: new Set([
    "id", "user_id", "amount", "status", "created_at",
  ]),
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

function assertTable(table: string): string {
  if (!ALLOWED_TABLES.has(table)) {
    throw new Error(`Invalid table: ${table}`)
  }
  return table
}

function assertColumn(table: string, column: string): string {
  const cols = ALLOWED_COLUMNS[table]
  if (!cols || !cols.has(column)) {
    throw new Error(`Invalid column for table ${table}: ${column}`)
  }
  return column
}

function pickAllowedData(table: string, data: Record<string, any>): Record<string, any> {
  const cols = ALLOWED_COLUMNS[table]
  if (!cols) {
    throw new Error(`Invalid table: ${table}`)
  }
  const out: Record<string, any> = {}
  for (const key of Object.keys(data)) {
    if (cols.has(key)) {
      out[key] = data[key]
    }
  }
  if (Object.keys(out).length === 0) {
    throw new Error("No valid columns supplied")
  }
  return out
}

function assertUuid(id: string): string {
  if (typeof id !== "string" || !UUID_RE.test(id)) {
    throw new Error("Invalid id: expected UUID")
  }
  return id
}

// Simple filter evaluator for in-memory mode
// Handles: "status = 'pending'", "email = 'alice@example.com'", "user_id = '...'"
function evalFilter(rows: any[], filter: string): any[] {
  // Match simple "column = 'value'" or "column ILIKE '%value%'"
  const eqMatch = filter.match(/^(\w+)\s*=\s*'([^']*)'$/)
  if (eqMatch) {
    const [, col, val] = eqMatch
    return rows.filter(r => String(r[col]) === val)
  }
  const ilikeMatch = filter.match(/^(\w+)\s+ILIKE\s+'%([^%]*)%'$/i)
  if (ilikeMatch) {
    const [, col, val] = ilikeMatch
    return rows.filter(r => String(r[col] || "").toLowerCase().includes(val.toLowerCase()))
  }
  return rows
}

// Parse a simple "column = 'value'" or "column ILIKE '%value%'" filter into
// a safely-parameterized query fragment. Falls back to no-op (returns all
// rows) if the filter does not match a recognized shape.
function parseFilterToParams(filter: string): { col: string; val: string; op: "eq" | "ilike" } | null {
  const eqMatch = filter.match(/^(\w+)\s*=\s*'([^']*)'$/)
  if (eqMatch) {
    return { col: eqMatch[1], val: eqMatch[2], op: "eq" }
  }
  const ilikeMatch = filter.match(/^(\w+)\s+ILIKE\s+'%([^%]*)%'$/i)
  if (ilikeMatch) {
    return { col: ilikeMatch[1], val: ilikeMatch[2], op: "ilike" }
  }
  return null
}

export async function query(table: string, filter?: string) {
  if (USE_MEMORY) {
    const rows = memDb[table] || []
    return filter ? evalFilter(rows, filter) : rows
  }
  const t = assertTable(table)
  if (filter) {
    const parsed = parseFilterToParams(filter)
    if (!parsed) {
      return sql!`SELECT * FROM ${sql!(t)}`
    }
    const safeCol = assertColumn(t, parsed.col)
    if (parsed.op === "eq") {
      return sql!`SELECT * FROM ${sql!(t)} WHERE ${sql!(safeCol)} = ${parsed.val}`
    }
    return sql!`SELECT * FROM ${sql!(t)} WHERE ${sql!(safeCol)} ILIKE ${"%" + parsed.val + "%"}`
  }
  return sql!`SELECT * FROM ${sql!(t)}`
}

export async function getById(table: string, id: string) {
  if (USE_MEMORY) {
    const safeId = assertUuid(id)
    return (memDb[table] || []).filter(r => r.id === safeId)
  }
  const t = assertTable(table)
  const safeId = assertUuid(id)
  return sql!`SELECT * FROM ${sql!(t)} WHERE id = ${safeId}`
}

export async function insertRow(table: string, data: Record<string, any>) {
  if (USE_MEMORY) {
    const id = data.id || crypto.randomUUID()
    const row = { id, ...data, created_at: new Date().toISOString() }
    if (!memDb[table]) memDb[table] = []
    memDb[table].push(row)
    return [row]
  }
  const t = assertTable(table)
  const safeData = pickAllowedData(t, data)
  return sql!`INSERT INTO ${sql!(t)} ${sql!(safeData)} RETURNING *`
}

export async function updateRow(table: string, id: string, data: Record<string, any>) {
  if (USE_MEMORY) {
    const rows = memDb[table] || []
    const idx = rows.findIndex(r => r.id === id)
    if (idx === -1) return [null]
    rows[idx] = { ...rows[idx], ...data }
    return [rows[idx]]
  }
  const t = assertTable(table)
  const safeId = assertUuid(id)
  const safeData = pickAllowedData(t, data)
  return sql!`UPDATE ${sql!(t)} SET ${sql!(safeData)} WHERE id = ${safeId} RETURNING *`
}

export async function deleteRow(table: string, id: string) {
  if (USE_MEMORY) {
    const rows = memDb[table] || []
    const safeId = assertUuid(id)
    memDb[table] = rows.filter(r => r.id !== safeId)
    return []
  }
  const t = assertTable(table)
  const safeId = assertUuid(id)
  return sql!`DELETE FROM ${sql!(t)} WHERE id = ${safeId}`
}

export default sql