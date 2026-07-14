import { NextResponse } from "next/server"
import { getUserFromRequest } from "@/lib/auth"
import { query, insertRow } from "@/lib/db"

// Authoritative server-side price table. Never trust client-supplied prices.
const PLAN_PRICES: Record<string, number> = {
  basic: 9.99,
  pro: 29.99,
  enterprise: 99.99,
}

// Explicit allow-list of plan identifiers that clients are permitted to select.
// Any plan not in this set (including internal/test plans) must be rejected.
const PUBLIC_PLANS: ReadonlySet<string> = new Set(["basic", "pro", "enterprise"])

// Basic validation for Idempotency-Key header format.
const IDEMPOTENCY_KEY_REGEX = /^[A-Za-z0-9_-]{16,128}$/

export async function POST(request: Request) {
  const user = getUserFromRequest(request)
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  }

  const idempotencyKey = request.headers.get("idempotency-key")
  if (!idempotencyKey || !IDEMPOTENCY_KEY_REGEX.test(idempotencyKey)) {
    return NextResponse.json(
      { error: "Missing or invalid Idempotency-Key header" },
      { status: 400 }
    )
  }

  // If we've already processed this key for this user, return the original response.
  const existing = await query(
    "SELECT response_body FROM idempotency_keys WHERE user_id = $1 AND idempotency_key = $2",
    [user.userId, idempotencyKey]
  )
  if (existing && existing.length > 0 && existing[0].response_body) {
    return NextResponse.json(existing[0].response_body)
  }

  const body = await request.json()

  // Only accept the plan identifier from the client; validate against the
  // public allow-list and look up price server-side.
  const { plan } = body

  if (
    typeof plan !== "string" ||
    !PUBLIC_PLANS.has(plan) ||
    !Object.prototype.hasOwnProperty.call(PLAN_PRICES, plan)
  ) {
    return NextResponse.json({ error: "Invalid plan" }, { status: 400 })
  }

  const price = PLAN_PRICES[plan]

  // Wrap order creation and idempotency record persistence in a single transaction
  // keyed by the idempotency record. The UNIQUE(user_id, idempotency_key) constraint
  // guarantees that concurrent duplicate requests cannot both create an order.
  try {
    await query("BEGIN", [])

    // Reserve the idempotency key first. If a concurrent request already inserted it,
    // this will fail on the unique constraint and we can return the stored response.
    await query(
      "INSERT INTO idempotency_keys (user_id, idempotency_key) VALUES ($1, $2)",
      [user.userId, idempotencyKey]
    )

    // Create the order in a pending state. The order MUST NOT be marked "paid"
    // here — that transition may only happen from a signature-verified webhook
    // delivered by the payment provider after a successful charge.
    const order = await insertRow("orders", {
      user_id: user.userId,
      plan: plan,
      amount: price,
      status: "pending",
    })

    const responseBody = {
      order: order[0],
      message: "Order created; awaiting payment",
    }

    // Persist the response so subsequent retries with the same key return the same result.
    await query(
      "UPDATE idempotency_keys SET response_body = $1 WHERE user_id = $2 AND idempotency_key = $3",
      [JSON.stringify(responseBody), user.userId, idempotencyKey]
    )

    await query("COMMIT", [])

    return NextResponse.json(responseBody)
  } catch (err) {
    await query("ROLLBACK", [])

    // If the failure was due to the unique constraint, another request already
    // processed (or is processing) this idempotency key. Return the stored response
    // if available.
    const replay = await query(
      "SELECT response_body FROM idempotency_keys WHERE user_id = $1 AND idempotency_key = $2",
      [user.userId, idempotencyKey]
    )
    if (replay && replay.length > 0 && replay[0].response_body) {
      return NextResponse.json(replay[0].response_body)
    }

    return NextResponse.json(
      { error: "Request is already being processed. Please retry." },
      { status: 409 }
    )
  }
}