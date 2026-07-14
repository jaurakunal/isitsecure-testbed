import { NextResponse } from "next/server"
import { getUserFromRequest } from "@/lib/auth"
import { query, insertRow } from "@/lib/db"

// Authoritative server-side price catalog. Prices are stored in the smallest
// currency unit (e.g. cents) to avoid floating-point issues.
const PRICE_CATALOG: Record<string, number> = {
  basic: 999,
  pro: 2999,
  enterprise: 9999,
}

// Basic UUID v4 / opaque token validation. We keep the accepted format
// permissive but bounded to avoid abuse of the idempotency store.
const IDEMPOTENCY_KEY_REGEX = /^[A-Za-z0-9_-]{8,128}$/

export async function POST(request: Request) {
  const user = getUserFromRequest(request)
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  }

  // Require a client-supplied idempotency key so that retried requests
  // (network retries, double-clicks, replays) do not create duplicate orders.
  const idempotencyKey = request.headers.get("idempotency-key")
  if (!idempotencyKey || !IDEMPOTENCY_KEY_REGEX.test(idempotencyKey)) {
    return NextResponse.json(
      { error: "Missing or invalid Idempotency-Key header" },
      { status: 400 }
    )
  }

  const body = await request.json()

  const { plan } = body

  if (typeof plan !== "string" || !Object.prototype.hasOwnProperty.call(PRICE_CATALOG, plan)) {
    return NextResponse.json({ error: "Invalid plan" }, { status: 400 })
  }

  // Look up the authoritative price from the server-side catalog.
  // Never trust a client-supplied price.
  const amount = PRICE_CATALOG[plan]

  // If we've already processed this (user, idempotency_key) pair, return the
  // original response instead of creating a new order. This assumes the
  // `orders` table has a UNIQUE constraint on (user_id, idempotency_key).
  const existing = await query(
    "SELECT * FROM orders WHERE user_id = $1 AND idempotency_key = $2 LIMIT 1",
    [user.userId, idempotencyKey]
  )

  if (existing && existing.length > 0) {
    const priorOrder = existing[0]
    // Ensure the retried request matches the original intent. Mismatches
    // indicate key reuse across different operations and must be rejected.
    if (priorOrder.plan !== plan || Number(priorOrder.amount) !== amount) {
      return NextResponse.json(
        { error: "Idempotency-Key reused with different request parameters" },
        { status: 409 }
      )
    }

    return NextResponse.json({
      order: priorOrder,
      status: priorOrder.status,
      message: "Order already created for this Idempotency-Key.",
    })
  }

  // Orders are created as 'pending' and should only transition to 'paid' via a
  // verified payment provider webhook (e.g. Stripe) with signature validation,
  // or a successful server-to-server capture response. This route must never
  // mark orders as paid based on client input.
  let order
  try {
    order = await insertRow("orders", {
      user_id: user.userId,
      plan: plan,
      amount: amount,
      status: "pending",
      idempotency_key: idempotencyKey,
    })
  } catch (err: any) {
    // Race condition: a concurrent request with the same (user, key) won the
    // insert. Fetch and return that order instead of surfacing a duplicate
    // key error to the client.
    const raced = await query(
      "SELECT * FROM orders WHERE user_id = $1 AND idempotency_key = $2 LIMIT 1",
      [user.userId, idempotencyKey]
    )
    if (raced && raced.length > 0) {
      return NextResponse.json({
        order: raced[0],
        status: raced[0].status,
        message: "Order already created for this Idempotency-Key.",
      })
    }
    throw err
  }

  return NextResponse.json({
    order: order[0],
    status: "pending",
    message: "Order created. Complete payment to activate.",
  })
}