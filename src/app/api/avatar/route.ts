import { NextResponse } from "next/server"
import { lookup } from "node:dns/promises"
import net from "node:net"
import { Agent, fetch as undiciFetch } from "undici"
import { cookies } from "next/headers"

// Strict allowlist of public image hosts
const ALLOWED_HOSTS = new Set<string>([
  "images.unsplash.com",
  "cdn.gravatar.com",
  "secure.gravatar.com",
  "avatars.githubusercontent.com",
])

const ALLOWED_IMAGE_TYPES = new Set<string>([
  "image/png",
  "image/jpeg",
  "image/gif",
  "image/webp",
  "image/svg+xml",
])

const MAX_BYTES = 5 * 1024 * 1024 // 5 MB
const FETCH_TIMEOUT_MS = 5000

function isPrivateIPv4(ip: string): boolean {
  const parts = ip.split(".").map((p) => parseInt(p, 10))
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n))) return true
  const [a, b] = parts
  if (a === 10) return true
  if (a === 127) return true // loopback
  if (a === 0) return true
  if (a === 172 && b >= 16 && b <= 31) return true
  if (a === 192 && b === 168) return true
  if (a === 169 && b === 254) return true // link-local / metadata (169.254.169.254)
  if (a === 100 && b >= 64 && b <= 127) return true // CGNAT
  if (a >= 224) return true // multicast / reserved
  return false
}

function isPrivateIPv6(ip: string): boolean {
  const lower = ip.toLowerCase()
  if (lower === "::1" || lower === "::") return true
  if (lower.startsWith("fe80")) return true // link-local
  if (lower.startsWith("fc") || lower.startsWith("fd")) return true // unique local
  if (lower.startsWith("::ffff:")) {
    // IPv4-mapped
    const v4 = lower.slice(7)
    if (net.isIPv4(v4)) return isPrivateIPv4(v4)
  }
  return false
}

function isSafeAddress(address: string, family: number): boolean {
  if (family === 4) return !isPrivateIPv4(address)
  if (family === 6) return !isPrivateIPv6(address)
  return false
}

async function resolveSafeAddress(
  hostname: string,
): Promise<{ address: string; family: number } | null> {
  try {
    const results = await lookup(hostname, { all: true })
    if (!results.length) return null
    // Every resolved address must be safe (defense against multi-A-record trickery).
    for (const { address, family } of results) {
      if (!isSafeAddress(address, family)) return null
    }
    // Pick the first safe address to pin the connection to.
    const chosen = results[0]
    return { address: chosen.address, family: chosen.family }
  } catch {
    return null
  }
}

function isAuthenticated(): boolean {
  // Basic authentication gate — require a session cookie to prevent
  // unauthenticated use of this endpoint as an open proxy.
  try {
    const jar = cookies()
    // Accept any of the common session cookie names used by this app.
    const session =
      jar.get("session")?.value ||
      jar.get("next-auth.session-token")?.value ||
      jar.get("__Secure-next-auth.session-token")?.value
    return !!session
  } catch {
    return false
  }
}

export async function GET(request: Request) {
  if (!isAuthenticated()) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  }

  const { searchParams } = new URL(request.url)
  const url = searchParams.get("url")

  if (!url) {
    return NextResponse.json({ error: "URL required" }, { status: 400 })
  }

  let parsed: URL
  try {
    parsed = new URL(url)
  } catch {
    return NextResponse.json({ error: "Invalid URL" }, { status: 400 })
  }

  if (parsed.protocol !== "https:") {
    return NextResponse.json({ error: "Only https URLs are allowed" }, { status: 400 })
  }

  // Reject embedded credentials in the URL.
  if (parsed.username || parsed.password) {
    return NextResponse.json({ error: "Credentials in URL are not allowed" }, { status: 400 })
  }

  // Enforce default https port (or explicit 443) to prevent talking to
  // arbitrary services co-hosted on the same allowlisted name.
  if (parsed.port && parsed.port !== "443") {
    return NextResponse.json({ error: "Port not allowed" }, { status: 400 })
  }

  if (!ALLOWED_HOSTS.has(parsed.hostname)) {
    return NextResponse.json({ error: "Host not allowed" }, { status: 400 })
  }

  const safe = await resolveSafeAddress(parsed.hostname)
  if (!safe) {
    return NextResponse.json({ error: "Host resolves to a disallowed address" }, { status: 400 })
  }

  const controller = new AbortController()
  const timeout = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS)

  // Pin the outbound connection to the pre-validated IP to avoid a
  // DNS-rebinding TOCTOU between resolveSafeAddress() and fetch().
  const pinnedAgent = new Agent({
    connect: {
      lookup: (
        _hostname: string,
        _options: unknown,
        cb: (err: NodeJS.ErrnoException | null, address: string, family: number) => void,
      ) => {
        cb(null, safe.address, safe.family)
      },
    },
    connectTimeout: FETCH_TIMEOUT_MS,
    headersTimeout: FETCH_TIMEOUT_MS,
    bodyTimeout: FETCH_TIMEOUT_MS,
  })

  try {
    const response = await undiciFetch(parsed.toString(), {
      redirect: "error", // refuse redirects; they could bypass allowlist
      signal: controller.signal,
      headers: { Accept: "image/*" },
      dispatcher: pinnedAgent,
    })

    if (!response.ok) {
      return NextResponse.json({ error: "Upstream fetch failed" }, { status: 502 })
    }

    const contentType = (response.headers.get("content-type") || "").split(";")[0].trim().toLowerCase()

    if (!ALLOWED_IMAGE_TYPES.has(contentType)) {
      return NextResponse.json({ error: "Unsupported content type" }, { status: 415 })
    }

    const contentLengthHeader = response.headers.get("content-length")
    if (contentLengthHeader) {
      const contentLength = parseInt(contentLengthHeader, 10)
      if (!Number.isNaN(contentLength) && contentLength > MAX_BYTES) {
        return NextResponse.json({ error: "Image too large" }, { status: 413 })
      }
    }

    // Read body with a hard size cap
    const reader = response.body?.getReader()
    if (!reader) {
      return NextResponse.json({ error: "Empty response body" }, { status: 502 })
    }

    const chunks: Uint8Array[] = []
    let received = 0
    while (true) {
      const { done, value } = await reader.read()
      if (done) break
      if (value) {
        received += value.byteLength
        if (received > MAX_BYTES) {
          try { await reader.cancel() } catch {}
          return NextResponse.json({ error: "Image too large" }, { status: 413 })
        }
        chunks.push(value)
      }
    }

    const buffer = new Uint8Array(received)
    let offset = 0
    for (const chunk of chunks) {
      buffer.set(chunk, offset)
      offset += chunk.byteLength
    }

    return new Response(buffer, {
      headers: {
        "Content-Type": contentType,
        "Cache-Control": "private, max-age=0, no-store",
        "X-Content-Type-Options": "nosniff",
      },
    })
  } catch {
    // Never surface upstream error details to the client
    return NextResponse.json({ error: "Failed to fetch image" }, { status: 502 })
  } finally {
    clearTimeout(timeout)
    try { await pinnedAgent.close() } catch {}
  }
}