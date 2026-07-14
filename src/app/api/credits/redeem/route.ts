import { NextResponse } from "next/server"
import { getUserFromRequest } from "@/lib/auth"
import { rawQuery } from "@/lib/db"

const MAX_REDEEM_AMOUNT = 1_000_000

export async function POST(request: Request) {
  const user = getUserFromRequest(request)
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  }

  const { amount } = await request.json()

  // Strict validation: must be a positive, safe integer within a sane bound.
  // Rejects negative (credit inflation), zero, NaN, floats, strings, and overflow.
  if (
    typeof amount !== "number" ||
    !Number.isFinite(amount) ||
    !Number.isInteger(amount) ||
    amount <= 0 ||
    amount > MAX_REDEEM_AMOUNT
  ) {
    return NextResponse.json(
      { error: "Invalid amount: must be a positive integer within allowed range" },
      { status: 400 }
    )
  }

  // Atomic conditional UPDATE: deduct only if sufficient balance exists.
  // This eliminates the TOCTOU race — the database enforces the invariant
  // that balance can never go negative, regardless of request concurrency.
  // Zero rows affected => either no credits row, or insufficient funds.
  const result = await rawQuery(
    `UPDATE credits
       SET balance = balance - $1
     WHERE user_id = $2
       AND balance >= $1
     RETURNING balance`,
    [amount, user.userId]
  )

  if (!result || result.length === 0) {
    // Determine whether the row exists to give a precise error.
    const existing = await rawQuery(
      `SELECT balance FROM credits WHERE user_id = $1`,
      [user.userId]
    )

    if (!existing || existing.length === 0) {
      return NextResponse.json({ error: "No credits found" }, { status: 404 })
    }

    return NextResponse.json({ error: "Insufficient credits" }, { status: 400 })
  }

  const newBalance = result[0].balance
  const previousBalance = newBalance + amount

  // Append-only ledger entry for auditability of the redemption.
  await rawQuery(
    `INSERT INTO credit_ledger (user_id, delta, balance_after, reason, created_at)
     VALUES ($1, $2, $3, $4, NOW())`,
    [user.userId, -amount, newBalance, "redeem"]
  )

  return NextResponse.json({
    previousBalance,
    redeemed: amount,
    newBalance,
  })
}