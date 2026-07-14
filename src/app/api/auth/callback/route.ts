import { NextResponse } from "next/server"
import { cookies } from "next/headers"
import { createServerClient } from "@supabase/ssr"

// Only allow redirects to safe, internal, relative paths.
function sanitizeRedirect(target: string | null): string {
  if (!target) return "/"
  // Must be a relative path starting with a single "/", and not a protocol-relative URL ("//...")
  // or a path that tries to escape via backslashes.
  if (
    typeof target !== "string" ||
    !target.startsWith("/") ||
    target.startsWith("//") ||
    target.startsWith("/\\")
  ) {
    return "/"
  }
  return target
}

export async function GET(request: Request) {
  const { searchParams } = new URL(request.url)
  const code = searchParams.get("code")
  const state = searchParams.get("state")
  const redirectTo = sanitizeRedirect(searchParams.get("redirect_to"))

  const cookieStore = cookies()
  const base = new URL(request.url).origin

  // CSRF protection: verify state parameter matches the one bound to this browser
  // via an httpOnly cookie set when the OAuth flow was initiated.
  const expectedState = cookieStore.get("oauth_state")?.value
  if (!state || !expectedState || state !== expectedState) {
    return NextResponse.redirect(new URL("/login?error=invalid_state", base).toString())
  }

  if (!code) {
    return NextResponse.redirect(new URL("/login?error=missing_code", base).toString())
  }

  // Exchange the authorization code for a session server-side.
  const supabase = createServerClient(
    process.env.NEXT_PUBLIC_SUPABASE_URL!,
    process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!,
    {
      cookies: {
        get(name: string) {
          return cookieStore.get(name)?.value
        },
        set(name: string, value: string, options: any) {
          cookieStore.set({ name, value, ...options })
        },
        remove(name: string, options: any) {
          cookieStore.set({ name, value: "", ...options })
        },
      },
    }
  )

  const { error } = await supabase.auth.exchangeCodeForSession(code)
  if (error) {
    return NextResponse.redirect(new URL("/login?error=exchange_failed", base).toString())
  }

  // Clear the one-time state cookie after successful use.
  cookieStore.set({
    name: "oauth_state",
    value: "",
    maxAge: 0,
    path: "/",
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
  })

  // Only redirect to a validated internal relative path.
  return NextResponse.redirect(new URL(redirectTo, base).toString())
}