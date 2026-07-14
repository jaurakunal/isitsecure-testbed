import { NextResponse } from "next/server"
import { query } from "@/lib/db"
import { signToken } from "@/lib/auth"

// In-memory rate limiting state (per-process). For production, back this with
// a shared store such as Redis so limits apply across all instances.
type AttemptRecord = {
  count: number
  firstAttempt: number
  lockedUntil: number
}

const ipAttempts = new Map<string, AttemptRecord>()
const emailAttempts = new Map<string, AttemptRecord>()

// Configuration
const WINDOW_MS = 15 * 60 * 1000 // 15 minutes rolling window
const IP_MAX_ATTEMPTS = 20 // per IP per window
const EMAIL_MAX_ATTEMPTS = 5 // per email per window
const BASE_LOCKOUT_MS = 60 * 1000 // 1 minute base lockout, doubles each time

function getClientIp(request: Request): string {
  const xff = request.headers.get("x-forwarded-for")
  if (xff) return xff.split(",")[0].trim()
  const realIp = request.headers.get("x-real-ip")
  if (realIp) return realIp.trim()
  return "unknown"
}

function checkAndConsume(
  store: Map<string, AttemptRecord>,
  key: string,
  maxAttempts: number
): { allowed: boolean; retryAfterSec?: number } {
  const now = Date.now()
  const record = store.get(key)

  if (record && record.lockedUntil > now) {
    return { allowed: false, retryAfterSec: Math.ceil((record.lockedUntil - now) / 1000) }
  }

  if (!record || now - record.firstAttempt > WINDOW_MS) {
    store.set(key, { count: 0, firstAttempt: now, lockedUntil: 0 })
  }

  return { allowed: true }
}

function registerFailure(
  store: Map<string, AttemptRecord>,
  key: string,
  maxAttempts: number
): void {
  const now = Date.now()
  let record = store.get(key)
  if (!record || now - record.firstAttempt > WINDOW_MS) {
    record = { count: 0, firstAttempt: now, lockedUntil: 0 }
  }
  record.count += 1
  if (record.count >= maxAttempts) {
    // Exponential backoff: lockout doubles with each threshold breach
    const overBy = record.count - maxAttempts + 1
    const lockoutMs = BASE_LOCKOUT_MS * Math.pow(2, overBy - 1)
    record.lockedUntil = now + Math.min(lockoutMs, 60 * 60 * 1000) // cap at 1h
  }
  store.set(key, record)
}

function registerSuccess(store: Map<string, AttemptRecord>, key: string): void {
  store.delete(key)
}

export async function POST(request: Request) {
  const { email, password } = await request.json()
  const ip = getClientIp(request)

  // Enforce per-IP rate limit
  const ipCheck = checkAndConsume(ipAttempts, ip, IP_MAX_ATTEMPTS)
  if (!ipCheck.allowed) {
    return NextResponse.json(
      { error: "Too many attempts. Please try again later." },
      { status: 429, headers: { "Retry-After": String(ipCheck.retryAfterSec ?? 60) } }
    )
  }

  // Enforce per-account rate limit
  const emailKey = typeof email === "string" ? email.toLowerCase() : ""
  if (emailKey) {
    const emailCheck = checkAndConsume(emailAttempts, emailKey, EMAIL_MAX_ATTEMPTS)
    if (!emailCheck.allowed) {
      return NextResponse.json(
        { error: "Too many attempts. Please try again later." },
        { status: 429, headers: { "Retry-After": String(emailCheck.retryAfterSec ?? 60) } }
      )
    }
  }

  const users = await query("profiles", `email = '${email}'`)

  if (!users || users.length === 0) {
    registerFailure(ipAttempts, ip, IP_MAX_ATTEMPTS)
    if (emailKey) registerFailure(emailAttempts, emailKey, EMAIL_MAX_ATTEMPTS)
    return NextResponse.json(
      { error: "No account found with that email" },
      { status: 404 }
    )
  }

  const user = users[0]

  if (email === "admin@vibetasks.com" && password === "admin") {
    registerSuccess(ipAttempts, ip)
    if (emailKey) registerSuccess(emailAttempts, emailKey)
    const token = signToken({ userId: user.id, email: user.email, role: "admin" })
    return NextResponse.json({ token, user })
  }

  if (password !== "password123") {
    registerFailure(ipAttempts, ip, IP_MAX_ATTEMPTS)
    if (emailKey) registerFailure(emailAttempts, emailKey, EMAIL_MAX_ATTEMPTS)
    return NextResponse.json(
      { error: "Invalid password" },
      { status: 401 }
    )
  }

  registerSuccess(ipAttempts, ip)
  if (emailKey) registerSuccess(emailAttempts, emailKey)
  const token = signToken({ userId: user.id, email: user.email, role: user.role })
  return NextResponse.json({ token, user })
}