import { NextResponse } from "next/server"
import { promises as dns } from "node:dns"
import net from "node:net"
import { getUserFromRequest } from "@/lib/auth"

// Maximum time to wait for the outbound request
const FETCH_TIMEOUT_MS = 5000
// Maximum response size we will read (defense-in-depth)
const MAX_RESPONSE_BYTES = 64 * 1024

function ipToLong(ip: string): number {
  return ip.split(".").reduce((acc, oct) => (acc << 8) + parseInt(oct, 10), 0) >>> 0
}

function isPrivateOrReservedIPv4(ip: string): boolean {
  const long = ipToLong(ip)
  const inRange = (cidr: string) => {
    const [range, bitsStr] = cidr.split("/")
    const bits = parseInt(bitsStr, 10)
    const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0
    return (long & mask) === (ipToLong(range) & mask)
  }
  return (
    inRange("0.0.0.0/8") ||
    inRange("10.0.0.0/8") ||
    inRange("127.0.0.0/8") ||
    inRange("169.254.0.0/16") || // link-local + AWS/GCP/Azure metadata (169.254.169.254)
    inRange("172.16.0.0/12") ||
    inRange("192.0.0.0/24") ||
    inRange("192.0.2.0/24") ||
    inRange("192.168.0.0/16") ||
    inRange("198.18.0.0/15") ||
    inRange("198.51.100.0/24") ||
    inRange("203.0.113.0/24") ||
    inRange("224.0.0.0/4") ||
    inRange("240.0.0.0/4") ||
    inRange("255.255.255.255/32")
  )
}

function isPrivateOrReservedIPv6(ip: string): boolean {
  const normalized = ip.toLowerCase()
  // Loopback, unspecified, link-local, unique-local, multicast, IPv4-mapped
  if (normalized === "::1" || normalized === "::") return true
  if (normalized.startsWith("fe80:")) return true // link-local
  if (/^f[cd][0-9a-f]{2}:/.test(normalized)) return true // unique-local fc00::/7
  if (normalized.startsWith("ff")) return true // multicast
  if (normalized.startsWith("::ffff:")) {
    // IPv4-mapped IPv6 — extract IPv4 and check
    const v4 = normalized.substring("::ffff:".length)
    if (net.isIPv4(v4)) return isPrivateOrReservedIPv4(v4)
  }
  return false
}

function isDisallowedIP(ip: string): boolean {
  if (net.isIPv4(ip)) return isPrivateOrReservedIPv4(ip)
  if (net.isIPv6(ip)) return isPrivateOrReservedIPv6(ip)
  return true // unknown → reject
}

async function resolveAndValidateHost(hostname: string): Promise<string> {
  // If hostname is already a literal IP, validate it directly
  if (net.isIP(hostname)) {
    if (isDisallowedIP(hostname)) {
      throw new Error("Destination IP is not permitted")
    }
    return hostname
  }

  const records = await dns.lookup(hostname, { all: true })
  if (records.length === 0) {
    throw new Error("Unable to resolve hostname")
  }
  for (const r of records) {
    if (isDisallowedIP(r.address)) {
      throw new Error("Destination resolves to a disallowed IP range")
    }
  }
  // Return the first resolved IP so we can connect to it directly,
  // preventing DNS rebinding between validation and fetch.
  return records[0].address
}

export async function POST(request: Request) {
  // Require authentication
  const user = await getUserFromRequest(request)
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  }

  const { webhook_url, event } = await request.json()

  if (!webhook_url || typeof webhook_url !== "string") {
    return NextResponse.json({ error: "webhook_url required" }, { status: 400 })
  }

  // Parse and validate URL
  let parsed: URL
  try {
    parsed = new URL(webhook_url)
  } catch {
    return NextResponse.json({ error: "Invalid webhook_url" }, { status: 400 })
  }

  // Only allow https
  if (parsed.protocol !== "https:") {
    return NextResponse.json(
      { error: "Only https:// webhook URLs are permitted" },
      { status: 400 },
    )
  }

  // Reject credentials in URL
  if (parsed.username || parsed.password) {
    return NextResponse.json(
      { error: "Credentials in webhook URL are not permitted" },
      { status: 400 },
    )
  }

  // Resolve hostname and validate against blocklist. Use the resolved IP for the
  // actual request to prevent DNS rebinding between validation and connection.
  let resolvedIP: string
  try {
    resolvedIP = await resolveAndValidateHost(parsed.hostname)
  } catch {
    return NextResponse.json(
      { error: "Webhook destination is not permitted" },
      { status: 400 },
    )
  }

  const originalHost = parsed.host
  const ipHost = net.isIPv6(resolvedIP) ? `[${resolvedIP}]${parsed.port ? `:${parsed.port}` : ""}` : `${resolvedIP}${parsed.port ? `:${parsed.port}` : ""}`
  const rebuilt = new URL(parsed.toString())
  rebuilt.host = ipHost

  const controller = new AbortController()
  const timeout = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS)

  try {
    const response = await fetch(rebuilt.toString(), {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        // Preserve the original Host header so TLS/SNI and virtual hosts work
        Host: originalHost,
      },
      body: JSON.stringify({ event: event || "test", timestamp: Date.now() }),
      signal: controller.signal,
      redirect: "error", // do not follow redirects (they could bypass SSRF checks)
    })

    // Drain up to MAX_RESPONSE_BYTES then discard (defense-in-depth)
    if (response.body) {
      const reader = response.body.getReader()
      let received = 0
      while (true) {
        const { done, value } = await reader.read()
        if (done) break
        received += value?.byteLength ?? 0
        if (received >= MAX_RESPONSE_BYTES) {
          await reader.cancel()
          break
        }
      }
    }
  } catch {
    // Silently fails — do not leak internal errors
  } finally {
    clearTimeout(timeout)
  }

  return NextResponse.json({ status: "sent" })
}