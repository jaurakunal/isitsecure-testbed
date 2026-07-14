import { NextResponse } from "next/server"
import { getUserFromRequest } from "@/lib/auth"
import { updateRow, getById } from "@/lib/db"

// Allowlist of permitted preference keys and their expected types.
// Never add authorization-sensitive keys (role, isAdmin, tenantId,
// featureFlags, billingTier, etc.) here — those must live in dedicated,
// server-managed columns.
const ALLOWED_PREFERENCES: Record<string, "string" | "number" | "boolean"> = {
  theme: "string",
  language: "string",
  timezone: "string",
  emailNotifications: "boolean",
  pushNotifications: "boolean",
  marketingEmails: "boolean",
  itemsPerPage: "number",
  dateFormat: "string",
}

function sanitizePreferences(input: unknown): Record<string, string | number | boolean> {
  const clean: Record<string, string | number | boolean> = {}
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    return clean
  }
  for (const [key, value] of Object.entries(input as Record<string, unknown>)) {
    // Explicitly guard against prototype-pollution keys
    if (key === "__proto__" || key === "constructor" || key === "prototype") {
      continue
    }
    const expectedType = ALLOWED_PREFERENCES[key]
    if (!expectedType) {
      continue // drop unknown keys
    }
    if (typeof value !== expectedType) {
      continue // drop values with wrong type
    }
    clean[key] = value as string | number | boolean
  }
  return clean
}

export async function PATCH(request: Request) {
  const user = getUserFromRequest(request)
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  }

  const body = await request.json()

  // Only allow known preference keys with correct value types
  const sanitized = sanitizePreferences(body)

  const settings = await getById("settings", user.userId)
  const currentPrefs = settings[0]?.preferences || {}
  const merged = { ...currentPrefs, ...sanitized }

  await updateRow("settings", settings[0].id, { preferences: JSON.stringify(merged) })

  return NextResponse.json({ preferences: merged })
}