import { NextResponse } from "next/server"
import { lookup } from "dns/promises"
import net from "net"
import https from "https"

const MAX_BYTES = 2 * 1024 * 1024 // 2MB cap
const FETCH_TIMEOUT_MS = 5000

// Optional allowlist of trusted hostnames (comma-separated env var).
// If set, only these hostnames are permitted.
const ALLOWED_HOSTS = (process.env.AVATAR_ALLOWED_HOSTS || "")
  .split(",")
  .map((h) => h.trim().toLowerCase())
  .filter(Boolean)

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

async function resolveSafeAddress(
  url: string,
): Promise<{ ok: true; address: string; family: number; hostname: string; parsed: URL } | { ok: false; reason: string }> {
  let parsed: URL
  try {
    parsed = new URL(url)
  } catch {
    return { ok: false, reason: "Invalid URL" }
  }

  if (parsed.protocol !== "https:") {
    return { ok: false, reason: "Only https URLs are allowed" }
  }

  // Reject embedded credentials
  if (parsed.username || parsed.password) {
    return { ok: false, reason: "URL must not contain credentials" }
  }

  // Restrict to default https port (or explicit 443)
  if (parsed.port && parsed.port !== "443") {
    return { ok: false, reason: "Only port 443 is allowed" }
  }

  const hostname = parsed.hostname

  // Enforce allowlist if configured
  if (ALLOWED_HOSTS.length > 0) {
    const host = hostname.toLowerCase()
    const allowed = ALLOWED_HOSTS.some(
      (h) => host === h || host.endsWith("." + h),
    )
    if (!allowed) {
      return { ok: false, reason: "Host is not on the allowlist" }
    }
  }

  // If host is a literal IP, validate it directly
  if (net.isIP(hostname) !== 0) {
    if (ipIsPrivateOrReserved(hostname)) {
      return { ok: false, reason: "Target address is not permitted" }
    }
    return {
      ok: true,
      address: hostname,
      family: net.isIP(hostname),
      hostname,
      parsed,
    }
  }

  // Resolve DNS and reject if any resolved address is private/reserved.
  try {
    const addrs = await lookup(hostname, { all: true })
    if (!addrs.length) return { ok: false, reason: "DNS resolution failed" }
    for (const a of addrs) {
      if (ipIsPrivateOrReserved(a.address)) {
        return { ok: false, reason: "Target address is not permitted" }
      }
    }
    // Pin to the first resolved address to prevent DNS rebinding between
    // validation and fetch. The connection is made to this IP, and TLS
    // SNI/Host header still use the original hostname.
    const first = addrs[0]
    return {
      ok: true,
      address: first.address,
      family: first.family,
      hostname,
      parsed,
    }
  } catch {
    return { ok: false, reason: "DNS resolution failed" }
  }
}

// Fetch over HTTPS pinned to a specific IP address to defeat DNS rebinding.
function fetchPinned(
  parsed: URL,
  address: string,
  signal: AbortSignal,
): Promise<{ statusCode: number; contentType: string; stream: NodeJS.ReadableStream }> {
  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        method: "GET",
        host: address, // connect directly to validated IP
        servername: parsed.hostname, // TLS SNI uses real hostname
        port: 443,
        path: parsed.pathname + parsed.search,
        headers: {
          host: parsed.hostname,
          accept: "image/*",
        },
        // Do not follow redirects
      },
      (res) => {
        // Reject redirects explicitly
        if (
          res.statusCode &&
          res.statusCode >= 300 &&
          res.statusCode < 400
        ) {
          res.resume()
          reject(new Error("Redirects are not allowed"))
          return
        }
        resolve({
          statusCode: res.statusCode || 0,
          contentType: (res.headers["content-type"] as string) || "",
          stream: res,
        })
      },
    )

    req.on("error", reject)
    signal.addEventListener("abort", () => {
      req.destroy(new Error("Request aborted"))
    })
    req.end()
  })
}

export async function GET(request: Request) {
  const { searchParams } = new URL(request.url)
  const url = searchParams.get("url")

  if (!url) {
    return NextResponse.json({ error: "URL required" }, { status: 400 })
  }

  const resolved = await resolveSafeAddress(url)
  if (!resolved.ok) {
    return NextResponse.json({ error: resolved.reason || "URL not allowed" }, { status: 400 })
  }

  const controller = new AbortController()
  const timeout = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS)

  try {
    const { contentType, stream } = await fetchPinned(
      resolved.parsed,
      resolved.address,
      controller.signal,
    )

    if (!contentType.startsWith("image/")) {
      // Never proxy non-image content back to the caller.
      stream.resume()
      return NextResponse.json(
        { error: "Resource is not an image" },
        { status: 415 },
      )
    }

    // Enforce size cap while reading the body
    const chunks: Buffer[] = []
    let received = 0
    let tooLarge = false

    await new Promise<void>((resolve, reject) => {
      stream.on("data", (chunk: Buffer) => {
        if (tooLarge) return
        received += chunk.byteLength
        if (received > MAX_BYTES) {
          tooLarge = true
          ;(stream as any).destroy?.()
          resolve()
          return
        }
        chunks.push(chunk)
      })
      stream.on("end", () => resolve())
      stream.on("error", reject)
    })

    if (tooLarge) {
      return NextResponse.json(
        { error: "Response too large" },
        { status: 413 },
      )
    }

    const buffer = Buffer.concat(chunks)
    return new Response(buffer, {
      headers: { "Content-Type": contentType },
    })
  } catch (error: any) {
    return NextResponse.json({ error: "Failed to fetch resource" }, { status: 500 })
  } finally {
    clearTimeout(timeout)
  }
}