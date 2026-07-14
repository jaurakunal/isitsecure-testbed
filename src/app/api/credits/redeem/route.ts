import { NextResponse } from "next/server"
import { getUserFromRequest } from "@/lib/auth"
import { query, updateRow } from "@/lib/db"

// VULNERABILITY: Race condition — no mutex on balance check + deduction
// Scanner: race_condition_scanner (#21), guided_dast: race_condition (#48)
// Scanner: llm_code_reviewer via financial_operation trigger (#50)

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

// Per-user async lock to serialize concurrent redemptions for the same user,
// closing the TOCTOU window between balance read and update.
const userLocks: Map<string, Promise<unknown>> = (globalThis as any).__redeemUserLocks ?? new Map()
;(globalThis as any).__redeemUserLocks = userLocks

async function withUserLock<T>(userId: string, fn: () => Promise<T>): Promise<T> {
  const prev = userLocks.get(userId) ?? Promise.resolve()
  let release: () => void = () => {}
  const next = new Promise<void>((resolve) => {
    release = resolve
  })
  userLocks.set(userId, prev.then(() => next))
  try {
    await prev
    return await fn()
  } finally {
    release()
    // Clean up if this is still the tail of the chain
    if (userLocks.get(userId) === prev.then(() => next)) {
      userLocks.delete(userId)
    }
  }
}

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

  // Serialize per-user to make balance check + deduction atomic.
  const response = await withUserLock(user.userId, async () => {
    // Re-check idempotency inside the lock in case a concurrent request populated it.
    const cached = idempotencyStore.get(idemKey)
    if (cached && cached.expiresAt > Date.now()) {
      return { status: 200 as const, body: cached.result }
    }

    const credits = await query("credits", `user_id = '${user.userId}'`)

    if (!credits || credits.length === 0) {
      return { status: 404 as const, body: { error: "No credits found" } }
    }

    const currentBalance = credits[0].balance

    if (currentBalance < amount) {
      return { status: 400 as const, body: { error: "Insufficient credits" } }
    }

    const newBalance = currentBalance - amount
    await updateRow("credits", credits[0].id, { balance: newBalance })

    const result: RedeemResult = {
      previousBalance: currentBalance,
      redeemed: amount,
      newBalance: newBalance,
    }

    idempotencyStore.set(idemKey, {
      expiresAt: Date.now() + IDEMPOTENCY_TTL_MS,
      result,
    })

    return { status: 200 as const, body: result }
  })

  return NextResponse.json(response.body, { status: response.status })
}