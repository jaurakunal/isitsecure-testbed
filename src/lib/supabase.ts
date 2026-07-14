import { createClient } from "@supabase/supabase-js"

// Public values — safe to expose to the client.
const supabaseUrl = process.env.NEXT_PUBLIC_SUPABASE_URL
const supabaseAnonKey = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY

if (!supabaseUrl || !supabaseAnonKey) {
  throw new Error("Missing NEXT_PUBLIC_SUPABASE_URL or NEXT_PUBLIC_SUPABASE_ANON_KEY environment variables")
}

export const supabase = createClient(supabaseUrl, supabaseAnonKey)

// Server-only admin client. The service role key bypasses RLS and must NEVER
// be bundled into client-side code. Guard against accidental browser imports
// and load the key exclusively from a server-side environment variable.
export function createSupabaseAdmin() {
  if (typeof window !== "undefined") {
    throw new Error("supabaseAdmin must not be used in the browser")
  }

  const serviceRoleKey = process.env.SUPABASE_SERVICE_ROLE_KEY
  if (!serviceRoleKey) {
    throw new Error("Missing SUPABASE_SERVICE_ROLE_KEY environment variable")
  }

  return createClient(supabaseUrl!, serviceRoleKey, {
    auth: {
      autoRefreshToken: false,
      persistSession: false,
    },
  })
}