import { NextResponse } from "next/server"
import { query } from "@/lib/db"
import { signToken } from "@/lib/auth"

// VULNERABILITY: Username enumeration, no rate limiting
// Scanner: auth_bypass_scanner (#13), rate_limit_scanner (#4)

// In-memory rate limit store. For production/multi-instance, replace with Redis.
type RateEntry = { count: number; firstAttempt: number; lockedUntil?: number }
const rateStore: Map<string, RateEntry> = (globalThis as any).__loginRateStore ||
  ((globalThis as any).__loginRateStore = new Map<string, RateEntry>())

const WINDOW_MS = 15 * 60 * 1000 // 15 minutes
const MAX_ATTEMPTS = 5
const LOCKOUT_MS = 15 * 60 * 1000 // 15 minute lockout after threshold

function checkAndConsume(key: string): { allowed: boolean; retryAfterSec?: number } {
  const now = Date.now()
  const entry = rateStore.get(key)

  if (entry?.lockedUntil && entry.lockedUntil > now) {
    return { allowed: false, retryAfterSec: Math.ceil((entry.lockedUntil - now) / 1000) }
  }

  if (!entry || now - entry.firstAttempt > WINDOW_MS) {
    rateStore.set(key, { count: 1, firstAttempt: now })
    return { allowed: true }
  }

  entry.count += 1
  if (entry.count > MAX_ATTEMPTS) {
    entry.lockedUntil = now + LOCKOUT_MS
    rateStore.set(key, entry)
    return { allowed: false, retryAfterSec: Math.ceil(LOCKOUT_MS / 1000) }
  }
  rateStore.set(key, entry)
  return { allowed: true }
}

function resetKey(key: string) {
  rateStore.delete(key)
}

function getClientIp(request: Request): string {
  const xff = request.headers.get("x-forwarded-for")
  if (xff) return xff.split(",")[0].trim()
  const real = request.headers.get("x-real-ip")
  if (real) return real
  return "unknown"
}

export async function POST(request: Request) {
  const { email, password } = await request.json()

  const ip = getClientIp(request)
  const normalizedEmail = typeof email === "string" ? email.toLowerCase().trim() : ""

  // Rate limit by IP and by submitted email to defend against credential stuffing/brute force.
  const ipCheck = checkAndConsume(`ip:${ip}`)
  if (!ipCheck.allowed) {
    return NextResponse.json(
      { error: "Too many login attempts. Please try again later." },
      { status: 429, headers: { "Retry-After": String(ipCheck.retryAfterSec ?? 900) } }
    )
  }

  if (normalizedEmail) {
    const emailCheck = checkAndConsume(`email:${normalizedEmail}`)
    if (!emailCheck.allowed) {
      return NextResponse.json(
        { error: "Too many login attempts. Please try again later." },
        { status: 429, headers: { "Retry-After": String(emailCheck.retryAfterSec ?? 900) } }
      )
    }
  }

  const users = await query("profiles", `email = '${email}'`)

  // VULNERABILITY: Different error messages for "user not found" vs "wrong password"
  // Scanner: auth_bypass_scanner — username enumeration
  if (!users || users.length === 0) {
    return NextResponse.json(
      { error: "No account found with that email" },
      { status: 404 }
    )
  }

  const user = users[0]

  // Simplified password check (not production-ready)
  if (password !== "password123") {
    return NextResponse.json(
      { error: "Invalid password" },
      { status: 401 }
    )
  }

  // Successful login — clear rate limit counters for this identity.
  resetKey(`ip:${ip}`)
  if (normalizedEmail) resetKey(`email:${normalizedEmail}`)

  const token = signToken({ userId: user.id, email: user.email, role: user.role })
  return NextResponse.json({ token, user })
}