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

// Hard-coded allowlist of tables that may be queried by id.
// Prevents attacker-controlled table names from being interpolated into SQL.
const ALLOWED_TABLES = new Set([
  "profiles",
  "tasks",
  "credits",
  "settings",
  "orders",
])

// Allowlist of columns per table that may be inserted. Prevents attacker-controlled
// object keys (e.g. spread from a request body) from injecting arbitrary columns.
const ALLOWED_INSERT_COLUMNS: Record<string, Set<string>> = {
  profiles: new Set(["id", "email", "display_name", "role", "is_admin", "avatar_url", "created_at"]),
  tasks: new Set(["id", "user_id", "title", "description", "status", "priority", "created_at"]),
  credits: new Set(["id", "user_id", "balance", "last_redeemed_at"]),
  settings: new Set(["id", "user_id", "preferences", "notifications_enabled"]),
  orders: new Set(["id", "user_id", "items", "total", "status", "created_at"]),
}

// Allowlist of columns per table that may be updated. Deliberately excludes
// sensitive/immutable columns like id, role, is_admin, created_at, user_id.
const ALLOWED_UPDATE_COLUMNS: Record<string, Set<string>> = {
  profiles: new Set(["display_name", "avatar_url"]),
  tasks: new Set(["title", "description", "status", "priority"]),
  credits: new Set(["balance", "last_redeemed_at"]),
  settings: new Set(["preferences", "notifications_enabled"]),
  orders: new Set(["items", "total", "status"]),
}

// Allowlist of columns per table that may appear in a filter (WHERE clause).
// Any column referenced by query() must be in this set.
const ALLOWED_FILTER_COLUMNS: Record<string, Set<string>> = {
  profiles: new Set(["id", "email", "display_name", "role", "is_admin", "created_at"]),
  tasks: new Set(["id", "user_id", "title", "status", "priority", "created_at"]),
  credits: new Set(["id", "user_id", "balance", "last_redeemed_at"]),
  settings: new Set(["id", "user_id", "notifications_enabled"]),
  orders: new Set(["id", "user_id", "status", "total", "created_at"]),
}

function assertAllowedTable(table: string): void {
  if (!ALLOWED_TABLES.has(table)) {
    throw new Error(`Table not allowed: ${table}`)
  }
}

function pickAllowedColumns(table: string, data: Record<string, any>): Record<string, any> {
  const allowed = ALLOWED_INSERT_COLUMNS[table]
  if (!allowed) {
    throw new Error(`No column allowlist for table: ${table}`)
  }
  const out: Record<string, any> = {}
  for (const key of Object.keys(data)) {
    if (allowed.has(key)) {
      out[key] = data[key]
    }
  }
  return out
}

function pickAllowedUpdateColumns(table: string, data: Record<string, any>): Record<string, any> {
  const allowed = ALLOWED_UPDATE_COLUMNS[table]
  if (!allowed) {
    throw new Error(`No update column allowlist for table: ${table}`)
  }
  const out: Record<string, any> = {}
  for (const key of Object.keys(data)) {
    if (allowed.has(key)) {
      out[key] = data[key]
    }
  }
  return out
}

// Structured filter type. Callers must pass a validated column name and value;
// values are always bound via parameterized queries.
export type QueryFilter =
  | { column: string; op?: "eq"; value: any }
  | { column: string; op: "ilike"; value: string }

function assertAllowedFilterColumn(table: string, column: string): void {
  const allowed = ALLOWED_FILTER_COLUMNS[table]
  if (!allowed || !allowed.has(column)) {
    throw new Error(`Filter column not allowed for table ${table}: ${column}`)
  }
}

// Simple filter evaluator for in-memory mode
function evalStructuredFilter(rows: any[], filter: QueryFilter): any[] {
  const op = filter.op || "eq"
  if (op === "eq") {
    return rows.filter(r => String(r[filter.column]) === String(filter.value))
  }
  if (op === "ilike") {
    const needle = String(filter.value).toLowerCase()
    return rows.filter(r => String(r[filter.column] || "").toLowerCase().includes(needle))
  }
  return rows
}

export async function query(table: string, filter?: QueryFilter) {
  // Fix: parameterized queries via postgres.js tagged template. The `table`
  // name is validated against ALLOWED_TABLES, the filter column against
  // ALLOWED_FILTER_COLUMNS, and the value is always bound as a parameter.
  assertAllowedTable(table)
  if (filter) {
    assertAllowedFilterColumn(table, filter.column)
  }

  if (USE_MEMORY) {
    const rows = memDb[table] || []
    return filter ? evalStructuredFilter(rows, filter) : rows
  }

  if (filter) {
    const op = filter.op || "eq"
    if (op === "ilike") {
      return sql!`SELECT * FROM ${sql!(table)} WHERE ${sql!(filter.column)} ILIKE ${"%" + String(filter.value) + "%"}`
    }
    return sql!`SELECT * FROM ${sql!(table)} WHERE ${sql!(filter.column)} = ${filter.value}`
  }
  return sql!`SELECT * FROM ${sql!(table)}`
}

export async function getById(table: string, id: string) {
  // Fix: use parameterized tagged template with an allowlisted table identifier.
  if (USE_MEMORY) {
    assertAllowedTable(table)
    return (memDb[table] || []).filter(r => r.id === id)
  }
  assertAllowedTable(table)
  return sql!`SELECT * FROM ${sql!(table)} WHERE id = ${id}`
}

export async function insertRow(table: string, data: Record<string, any>) {
  if (USE_MEMORY) {
    const id = data.id || crypto.randomUUID()
    const row = { id, ...data, created_at: new Date().toISOString() }
    if (!memDb[table]) memDb[table] = []
    memDb[table].push(row)
    return [row]
  }
  // Fix: allowlist table + columns, then use postgres.js parameterized helper
  // which safely binds both identifiers and values, preventing SQL injection.
  assertAllowedTable(table)
  const safeData = pickAllowedColumns(table, data)
  return sql!`INSERT INTO ${sql!(table)} ${sql!(safeData)} RETURNING *`
}

export async function updateRow(table: string, id: string, data: Record<string, any>) {
  if (USE_MEMORY) {
    const rows = memDb[table] || []
    const idx = rows.findIndex(r => r.id === id)
    if (idx === -1) return [null]
    rows[idx] = { ...rows[idx], ...data }
    return [rows[idx]]
  }
  // Fix: allowlist table + columns, then use postgres.js parameterized helper
  // which safely binds identifiers and values. Prevents SQL injection via
  // both key names (e.g. injecting extra columns like is_admin) and values.
  assertAllowedTable(table)
  const safeData = pickAllowedUpdateColumns(table, data)
  if (Object.keys(safeData).length === 0) {
    // Nothing to update; return current row.
    return sql!`SELECT * FROM ${sql!(table)} WHERE id = ${id}`
  }
  return sql!`UPDATE ${sql!(table)} SET ${sql!(safeData)} WHERE id = ${id} RETURNING *`
}

export async function deleteRow(table: string, id: string) {
  if (USE_MEMORY) {
    const rows = memDb[table] || []
    memDb[table] = rows.filter(r => r.id !== id)
    return []
  }
  assertAllowedTable(table)
  return sql!`DELETE FROM ${sql!(table)} WHERE id = ${id}`
}

export default sql