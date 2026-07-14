import { NextResponse } from "next/server"
import { writeFile, mkdir } from "fs/promises"
import path from "path"
import { randomUUID } from "crypto"
import { getUserFromRequest } from "@/lib/auth"

// Allowlist of acceptable content-types and their canonical extensions
const ALLOWED_TYPES: Record<string, string> = {
  "image/jpeg": ".jpg",
  "image/png": ".png",
  "image/gif": ".gif",
  "image/webp": ".webp",
}

const MAX_SIZE = 10 * 1024 * 1024 // 10 MB

// Magic-byte signatures for supported image types. This prevents attackers from
// bypassing MIME validation by lying about Content-Type.
function detectImageType(buf: Buffer): string | null {
  if (buf.length < 12) return null
  // JPEG: FF D8 FF
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    return "image/jpeg"
  }
  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (
    buf[0] === 0x89 &&
    buf[1] === 0x50 &&
    buf[2] === 0x4e &&
    buf[3] === 0x47 &&
    buf[4] === 0x0d &&
    buf[5] === 0x0a &&
    buf[6] === 0x1a &&
    buf[7] === 0x0a
  ) {
    return "image/png"
  }
  // GIF: "GIF87a" or "GIF89a"
  if (
    buf[0] === 0x47 &&
    buf[1] === 0x49 &&
    buf[2] === 0x46 &&
    buf[3] === 0x38 &&
    (buf[4] === 0x37 || buf[4] === 0x39) &&
    buf[5] === 0x61
  ) {
    return "image/gif"
  }
  // WEBP: "RIFF"...."WEBP"
  if (
    buf[0] === 0x52 &&
    buf[1] === 0x49 &&
    buf[2] === 0x46 &&
    buf[3] === 0x46 &&
    buf[8] === 0x57 &&
    buf[9] === 0x45 &&
    buf[10] === 0x42 &&
    buf[11] === 0x50
  ) {
    return "image/webp"
  }
  return null
}

export async function POST(request: Request) {
  // Require authentication — reject unauthenticated uploads outright.
  const user = await getUserFromRequest(request)
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  }

  const formData = await request.formData()
  const file = formData.get("file") as File

  if (!file) {
    return NextResponse.json({ error: "No file provided" }, { status: 400 })
  }

  // Validate the client-supplied content-type against the allowlist first.
  const declaredType = file.type
  const extension = ALLOWED_TYPES[declaredType]
  if (!extension) {
    return NextResponse.json(
      { error: "Unsupported file type" },
      { status: 400 }
    )
  }

  if (file.size > MAX_SIZE) {
    return NextResponse.json({ error: "File too large" }, { status: 400 })
  }

  const bytes = await file.arrayBuffer()
  const buffer = Buffer.from(bytes)

  // Verify magic bytes match the declared content-type. This blocks HTML/SVG/
  // script payloads masquerading as images.
  const detectedType = detectImageType(buffer)
  if (!detectedType || detectedType !== declaredType) {
    return NextResponse.json(
      { error: "File contents do not match declared type" },
      { status: 400 }
    )
  }

  // Store uploads OUTSIDE the web root so they cannot be served as static
  // content (which would allow same-origin execution of any bypassed payload).
  // A separate API route should stream these with Content-Disposition:
  // attachment and a restrictive CSP.
  const uploadDir = path.join(process.cwd(), "private", "uploads")
  await mkdir(uploadDir, { recursive: true })

  // Generate a safe, server-side filename (UUID + validated extension)
  const filename = `${randomUUID()}${extension}`
  const destination = path.join(uploadDir, filename)

  // Defense-in-depth: verify the resolved path stays within uploadDir
  const resolvedDest = path.resolve(destination)
  const resolvedDir = path.resolve(uploadDir)
  if (
    resolvedDest !== path.join(resolvedDir, filename) ||
    !resolvedDest.startsWith(resolvedDir + path.sep)
  ) {
    return NextResponse.json({ error: "Invalid file path" }, { status: 400 })
  }

  await writeFile(resolvedDest, buffer)

  return NextResponse.json({
    url: `/api/uploads/${filename}`,
    size: buffer.length,
  })
}