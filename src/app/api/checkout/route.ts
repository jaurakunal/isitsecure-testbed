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

export async function POST(request: Request) {
  const user = getUserFromRequest(request)
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  }

  const body = await request.json()

  const { plan } = body

  if (typeof plan !== "string" || !Object.prototype.hasOwnProperty.call(PRICE_CATALOG, plan)) {
    return NextResponse.json({ error: "Invalid plan" }, { status: 400 })
  }

  // Look up the authoritative price from the server-side catalog.
  // Never trust a client-supplied price.
  const amount = PRICE_CATALOG[plan]

  // Orders are created as 'pending' and should only transition to 'paid' via a
  // verified payment provider webhook (e.g. Stripe) with signature validation,
  // or a successful server-to-server capture response. This route must never
  // mark orders as paid based on client input.
  const order = await insertRow("orders", {
    user_id: user.userId,
    plan: plan,
    amount: amount,
    status: "pending",
  })

  return NextResponse.json({
    order: order[0],
    status: "pending",
    message: "Order created. Complete payment to activate.",
  })
}