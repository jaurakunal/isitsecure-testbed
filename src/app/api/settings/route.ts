import { NextResponse } from "next/server"
import { getUserFromRequest } from "@/lib/auth"
import { updateRow, insertRow, findRows } from "@/lib/db"
import { z } from "zod"

// Strict allowlist schema for user-writable preferences.
// Any key not defined here is dropped. Values are size- and type-constrained.
const PreferencesSchema = z.object({
  theme: z.enum(["light", "dark", "system"]).optional(),
  language: z.string().min(2).max(10).optional(),
  timezone: z.string().max(64).optional(),
  emailNotifications: z.boolean().optional(),
  pushNotifications: z.boolean().optional(),
  marketingEmails: z.boolean().optional(),
  density: z.enum(["comfortable", "compact"]).optional(),
}).strict()

const MAX_BODY_BYTES = 4096

// Prototype-polluting keys that must never be merged.
const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"])

function stripForbiddenKeys<T extends Record<string, unknown>>(obj: T): T {
  const clean: Record<string, unknown> = {}
  for (const key of Object.keys(obj)) {
    if (FORBIDDEN_KEYS.has(key)) continue
    clean[key] = obj[key]
  }
  return clean as T
}

export async function PATCH(request: Request) {
  const user = getUserFromRequest(request)
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  }

  // Enforce a maximum payload size to prevent storage exhaustion / DoS.
  const raw = await request.text()
  if (raw.length > MAX_BODY_BYTES) {
    return NextResponse.json({ error: "Payload too large" }, { status: 413 })
  }

  let parsed: unknown
  try {
    parsed = raw.length === 0 ? {} : JSON.parse(raw)
  } catch {
    return NextResponse.json({ error: "Invalid JSON" }, { status: 400 })
  }

  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return NextResponse.json({ error: "Invalid body" }, { status: 400 })
  }

  // Validate against the strict allowlist; reject unknown fields.
  const result = PreferencesSchema.safeParse(parsed)
  if (!result.success) {
    return NextResponse.json(
      { error: "Invalid preferences", details: result.error.flatten() },
      { status: 400 },
    )
  }

  const safeBody = stripForbiddenKeys(result.data as Record<string, unknown>)

  // Look up settings explicitly by owning user_id (not by primary key),
  // to prevent cross-tenant writes if row IDs and user IDs diverge.
  const settings = await findRows("settings", { user_id: user.userId })
  const settingsRow = settings[0]

  // Explicit ownership assertion before any write.
  if (settingsRow && settingsRow.user_id !== user.userId) {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 })
  }

  const currentPrefsRaw = settingsRow?.preferences || {}
  const currentPrefs = stripForbiddenKeys(
    typeof currentPrefsRaw === "object" && currentPrefsRaw !== null
      ? (currentPrefsRaw as Record<string, unknown>)
      : {},
  )

  const merged = Object.assign(Object.create(null), currentPrefs, safeBody)

  const serialized = JSON.stringify(merged)
  if (serialized.length > MAX_BODY_BYTES) {
    return NextResponse.json({ error: "Preferences too large" }, { status: 413 })
  }

  if (!settingsRow) {
    // No settings row exists for this user; create one explicitly bound to them.
    await insertRow("settings", { user_id: user.userId, preferences: serialized })
  } else {
    await updateRow("settings", settingsRow.id, { preferences: serialized })
  }

  return NextResponse.json({ preferences: merged })
}