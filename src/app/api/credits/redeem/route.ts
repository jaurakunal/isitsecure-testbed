import { NextResponse } from "next/server"
import { getUserFromRequest } from "@/lib/auth"
import { sql } from "@/lib/db"

// Fix: Perform balance check + deduction as a single atomic DB operation to
// eliminate the TOCTOU race window. `UPDATE ... WHERE balance >= amount RETURNING`
// guarantees that concurrent requests cannot both succeed on the same funds.

const MAX_REDEEM_AMOUNT = 1_000_000

// In-process idempotency cache: maps "userId:idempotencyKey" -> stored response
// Prevents duplicate processing of retried requests.
type RedeemResult = {
  previousBalance: number
  redeemed: number
  newBalance: number
}
const idempotencyStore: Map<string, { expiresAt: number; result: RedeemResult }> = (
  globalThis as any
).__redeemIdempotencyStore ?? new Map()
;(globalThis as any).__redeemIdempotencyStore = idempotencyStore

const IDEMPOTENCY_TTL_MS = 24 * 60 * 60 * 1000 // 24 hours

function cleanupExpiredIdempotency() {
  const now = Date.now()
  for (const [key, entry] of idempotencyStore) {
    if (entry.expiresAt <= now) {
      idempotencyStore.delete(key)
    }
  }
}

export async function POST(request: Request) {
  const user = getUserFromRequest(request)
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  }

  // Require an idempotency key to safely deduplicate retries.
  const idempotencyKey =
    request.headers.get("idempotency-key") || request.headers.get("x-idempotency-key")
  if (!idempotencyKey || typeof idempotencyKey !== "string" || idempotencyKey.length < 8 || idempotencyKey.length > 200) {
    return NextResponse.json(
      { error: "Missing or invalid Idempotency-Key header" },
      { status: 400 }
    )
  }

  const { amount } = await request.json()

  // Validate amount: must be a positive, finite integer within allowed range
  if (
    typeof amount !== "number" ||
    !Number.isFinite(amount) ||
    !Number.isInteger(amount) ||
    amount <= 0 ||
    amount > MAX_REDEEM_AMOUNT
  ) {
    return NextResponse.json(
      { error: "Invalid amount: must be a positive integer" },
      { status: 400 }
    )
  }

  cleanupExpiredIdempotency()
  const idemKey = `${user.userId}:${idempotencyKey}`

  // If we've already processed this key, return the original result.
  const existing = idempotencyStore.get(idemKey)
  if (existing && existing.expiresAt > Date.now()) {
    return NextResponse.json(existing.result)
  }

  // Atomic conditional update: only deducts if sufficient funds exist.
  // Returns the previous and new balance in one round-trip. Concurrent
  // requests cannot double-spend because the WHERE clause is evaluated
  // atomically with the UPDATE at the database level.
  const rows = await sql`
    UPDATE credits
    SET balance = balance - ${amount}
    WHERE user_id = ${user.userId}
      AND balance >= ${amount}
    RETURNING balance AS new_balance, balance + ${amount} AS previous_balance
  `

  if (!rows || rows.length === 0) {
    // Distinguish "no credits row" from "insufficient balance".
    const existingRows = await sql`
      SELECT balance FROM credits WHERE user_id = ${user.userId}
    `
    if (!existingRows || existingRows.length === 0) {
      return NextResponse.json({ error: "No credits found" }, { status: 404 })
    }
    return NextResponse.json({ error: "Insufficient credits" }, { status: 400 })
  }

  const result: RedeemResult = {
    previousBalance: Number(rows[0].previous_balance),
    redeemed: amount,
    newBalance: Number(rows[0].new_balance),
  }

  // Cache the result for the idempotency key. Note: for full cross-process
  // idempotency safety, a unique DB constraint on (user_id, idempotency_key)
  // in a redemptions table should be added.
  idempotencyStore.set(idemKey, {
    expiresAt: Date.now() + IDEMPOTENCY_TTL_MS,
    result,
  })

  return NextResponse.json(result)
}