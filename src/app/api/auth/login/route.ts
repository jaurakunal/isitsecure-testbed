import { NextResponse } from "next/server"
import bcrypt from "bcryptjs"
import { query } from "@/lib/db"
import { signToken } from "@/lib/auth"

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

// Precomputed dummy bcrypt hash used to keep timing similar when the user does not exist.
// This is a hash of a random string; it will never match any submitted password.
const DUMMY_BCRYPT_HASH =
  "$2b$12$CwTycUXWue0Thq9StjUM0uJ8e6iC3F1qF3f5m3o6vY5n1z9Y5m5mS"

const GENERIC_AUTH_ERROR = "Invalid email or password"

// Explicit DTO: only expose non-sensitive fields to clients.
// Never spread the raw DB row — future columns must be opted-in here.
type PublicUser = {
  id: unknown
  email: unknown
  display_name: unknown
  role: unknown
}

function toPublicUser(user: Record<string, unknown>): PublicUser {
  return {
    id: user.id,
    email: user.email,
    display_name: user.display_name ?? user.displayName ?? null,
    role: user.role,
  }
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

  if (!normalizedEmail || typeof password !== "string" || password.length === 0) {
    // Still perform a dummy compare to equalize timing.
    await bcrypt.compare("invalid", DUMMY_BCRYPT_HASH)
    return NextResponse.json({ error: GENERIC_AUTH_ERROR }, { status: 401 })
  }

  const users = await query("profiles", `email = '${normalizedEmail}'`)

  const user = users && users.length > 0 ? users[0] : null

  // Always perform a bcrypt compare to avoid leaking user existence via timing.
  const storedHash: string =
    (user && typeof user.password_hash === "string" && user.password_hash) ||
    DUMMY_BCRYPT_HASH

  let passwordOk = false
  try {
    passwordOk = await bcrypt.compare(password, storedHash)
  } catch {
    passwordOk = false
  }

  if (!user || !passwordOk) {
    return NextResponse.json({ error: GENERIC_AUTH_ERROR }, { status: 401 })
  }

  // Successful login — clear rate limit counters for this identity.
  resetKey(`ip:${ip}`)
  if (normalizedEmail) resetKey(`email:${normalizedEmail}`)

  const token = signToken({ userId: user.id, email: user.email, role: user.role })
  // Return only an explicit, minimal DTO — never the raw DB row.
  const safeUser = toPublicUser(user as Record<string, unknown>)
  return NextResponse.json({ token, user: safeUser })
}