import { NextResponse } from "next/server"
import { lookup } from "dns/promises"
import net from "net"

const MAX_BYTES = 2 * 1024 * 1024 // 2MB cap
const FETCH_TIMEOUT_MS = 5000

function ipIsPrivateOrReserved(ip: string): boolean {
  if (net.isIP(ip) === 0) return true

  if (net.isIP(ip) === 4) {
    const parts = ip.split(".").map((n) => parseInt(n, 10))
    const [a, b] = parts
    if (a === 10) return true
    if (a === 127) return true // loopback
    if (a === 0) return true
    if (a === 169 && b === 254) return true // link-local
    if (a === 172 && b >= 16 && b <= 31) return true
    if (a === 192 && b === 168) return true
    if (a === 100 && b >= 64 && b <= 127) return true // CGNAT
    if (a >= 224) return true // multicast / reserved
    return false
  }

  // IPv6
  const lower = ip.toLowerCase()
  if (lower === "::1" || lower === "::") return true
  if (lower.startsWith("fe80")) return true // link-local
  if (lower.startsWith("fc") || lower.startsWith("fd")) return true // ULA
  if (lower.startsWith("ff")) return true // multicast
  // IPv4-mapped IPv6
  if (lower.startsWith("::ffff:")) {
    const v4 = lower.split(":").pop() || ""
    if (net.isIP(v4) === 4) return ipIsPrivateOrReserved(v4)
  }
  return false
}

async function isSafeUrl(url: string): Promise<{ ok: boolean; reason?: string }> {
  let parsed: URL
  try {
    parsed = new URL(url)
  } catch {
    return { ok: false, reason: "Invalid URL" }
  }

  if (parsed.protocol !== "https:") {
    return { ok: false, reason: "Only https URLs are allowed" }
  }

  const hostname = parsed.hostname

  // If host is a literal IP, validate it directly
  if (net.isIP(hostname) !== 0) {
    if (ipIsPrivateOrReserved(hostname)) {
      return { ok: false, reason: "Target address is not permitted" }
    }
    return { ok: true }
  }

  // Resolve DNS and reject if any resolved address is private/reserved
  try {
    const addrs = await lookup(hostname, { all: true })
    if (!addrs.length) return { ok: false, reason: "DNS resolution failed" }
    for (const a of addrs) {
      if (ipIsPrivateOrReserved(a.address)) {
        return { ok: false, reason: "Target address is not permitted" }
      }
    }
  } catch {
    return { ok: false, reason: "DNS resolution failed" }
  }

  return { ok: true }
}

export async function GET(request: Request) {
  const { searchParams } = new URL(request.url)
  const url = searchParams.get("url")

  if (!url) {
    return NextResponse.json({ error: "URL required" }, { status: 400 })
  }

  const safety = await isSafeUrl(url)
  if (!safety.ok) {
    return NextResponse.json({ error: safety.reason || "URL not allowed" }, { status: 400 })
  }

  const controller = new AbortController()
  const timeout = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS)

  try {
    const response = await fetch(url, {
      signal: controller.signal,
      redirect: "error", // do not follow redirects (would bypass validation)
    })
    const contentType = response.headers.get("content-type") || ""

    if (!contentType.startsWith("image/")) {
      // Never proxy non-image content back to the caller.
      return NextResponse.json(
        { error: "Resource is not an image" },
        { status: 415 },
      )
    }

    // Enforce size cap while reading the body
    const reader = response.body?.getReader()
    if (!reader) {
      return NextResponse.json({ error: "Empty response" }, { status: 502 })
    }

    const chunks: Uint8Array[] = []
    let received = 0
    while (true) {
      const { done, value } = await reader.read()
      if (done) break
      if (value) {
        received += value.byteLength
        if (received > MAX_BYTES) {
          try {
            await reader.cancel()
          } catch {}
          return NextResponse.json(
            { error: "Response too large" },
            { status: 413 },
          )
        }
        chunks.push(value)
      }
    }

    const buffer = Buffer.concat(chunks.map((c) => Buffer.from(c)))
    return new Response(buffer, {
      headers: { "Content-Type": contentType },
    })
  } catch (error: any) {
    return NextResponse.json({ error: "Failed to fetch resource" }, { status: 500 })
  } finally {
    clearTimeout(timeout)
  }
}