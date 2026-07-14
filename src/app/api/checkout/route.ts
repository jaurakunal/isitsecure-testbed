import { NextResponse } from "next/server"
import { getUserFromRequest } from "@/lib/auth"
import { query, insertRow } from "@/lib/db"

// Authoritative server-side price table. Never trust client-supplied prices.
const PLAN_PRICES: Record<string, number> = {
  basic: 9.99,
  pro: 29.99,
  enterprise: 99.99,
}

export async function POST(request: Request) {
  const user = getUserFromRequest(request)
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  }

  const body = await request.json()

  // Only accept the plan identifier from the client; look up price server-side.
  const { plan } = body

  if (typeof plan !== "string" || !Object.prototype.hasOwnProperty.call(PLAN_PRICES, plan)) {
    return NextResponse.json({ error: "Invalid plan" }, { status: 400 })
  }

  const price = PLAN_PRICES[plan]

  const order = await insertRow("orders", {
    user_id: user.userId,
    plan: plan,
    amount: price,
    status: "paid",
  })

  return NextResponse.json({ order: order[0], message: "Payment processed" })
}