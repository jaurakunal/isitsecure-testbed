import { NextResponse } from "next/server"
import { writeFile, mkdir } from "fs/promises"
import path from "path"
import crypto from "crypto"
import { getUserFromRequest } from "@/lib/auth"

// Allowlist of accepted MIME types mapped to safe extensions
const ALLOWED_TYPES: Record<string, string> = {
  "image/jpeg": ".jpg",
  "image/png": ".png",
  "image/gif": ".gif",
  "image/webp": ".webp",
}

const MAX_FILE_SIZE = 5 * 1024 * 1024 // 5 MB

// Verify file type via magic bytes rather than trusting Content-Type
function detectMimeFromMagicBytes(buffer: Buffer): string | null {
  if (buffer.length < 12) return null

  // JPEG: FF D8 FF
  if (buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) {
    return "image/jpeg"
  }
  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (
    buffer[0] === 0x89 &&
    buffer[1] === 0x50 &&
    buffer[2] === 0x4e &&
    buffer[3] === 0x47 &&
    buffer[4] === 0x0d &&
    buffer[5] === 0x0a &&
    buffer[6] === 0x1a &&
    buffer[7] === 0x0a
  ) {
    return "image/png"
  }
  // GIF: 47 49 46 38 (37|39) 61  -> "GIF87a" or "GIF89a"
  if (
    buffer[0] === 0x47 &&
    buffer[1] === 0x49 &&
    buffer[2] === 0x46 &&
    buffer[3] === 0x38 &&
    (buffer[4] === 0x37 || buffer[4] === 0x39) &&
    buffer[5] === 0x61
  ) {
    return "image/gif"
  }
  // WEBP: "RIFF"...."WEBP"
  if (
    buffer[0] === 0x52 &&
    buffer[1] === 0x49 &&
    buffer[2] === 0x46 &&
    buffer[3] === 0x46 &&
    buffer[8] === 0x57 &&
    buffer[9] === 0x45 &&
    buffer[10] === 0x42 &&
    buffer[11] === 0x50
  ) {
    return "image/webp"
  }
  return null
}

export async function POST(request: Request) {
  // Require authentication
  const user = await getUserFromRequest(request)
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  }

  // Reject oversized requests early based on Content-Length, before buffering.
  // Note: infrastructure (reverse proxy / Next.js body size config) should
  // also enforce a hard cap as defense-in-depth.
  const contentLengthHeader = request.headers.get("content-length")
  if (contentLengthHeader) {
    const contentLength = Number(contentLengthHeader)
    if (!Number.isFinite(contentLength) || contentLength < 0) {
      return NextResponse.json({ error: "Invalid Content-Length" }, { status: 400 })
    }
    // Allow some overhead for multipart boundaries/headers on top of MAX_FILE_SIZE.
    if (contentLength > MAX_FILE_SIZE + 1024) {
      return NextResponse.json({ error: "File too large" }, { status: 413 })
    }
  } else {
    // Require Content-Length so we can enforce a size cap before buffering.
    return NextResponse.json(
      { error: "Content-Length required" },
      { status: 411 }
    )
  }

  const formData = await request.formData()
  const file = formData.get("file") as File

  if (!file) {
    return NextResponse.json({ error: "No file provided" }, { status: 400 })
  }

  if (file.size > MAX_FILE_SIZE) {
    return NextResponse.json({ error: "File too large" }, { status: 413 })
  }

  const bytes = await file.arrayBuffer()
  const buffer = Buffer.from(bytes)

  // Defense-in-depth: re-check the actual buffered size in case file.size or
  // Content-Length were missing/misreported.
  if (buffer.length > MAX_FILE_SIZE) {
    return NextResponse.json({ error: "File too large" }, { status: 413 })
  }

  // Validate via magic bytes, not the client-supplied Content-Type
  const detectedMime = detectMimeFromMagicBytes(buffer)
  if (!detectedMime || !(detectedMime in ALLOWED_TYPES)) {
    return NextResponse.json(
      { error: "Unsupported file type" },
      { status: 415 }
    )
  }

  // Generate a random server-side filename; ignore the user-supplied name
  // entirely to prevent path traversal and content-sniffing attacks.
  const extension = ALLOWED_TYPES[detectedMime]
  const randomName = crypto.randomBytes(16).toString("hex") + extension

  // Store uploads OUTSIDE of `public/` so they are never served directly by
  // Next.js from the app origin. They must be fetched via an authenticated
  // download route that sets an explicit Content-Type and
  // Content-Disposition: attachment header.
  const uploadDir = path.join(process.cwd(), "private-uploads")
  await mkdir(uploadDir, { recursive: true })

  const destPath = path.join(uploadDir, randomName)
  // Defense-in-depth: ensure the resolved path stays within uploadDir
  if (!destPath.startsWith(uploadDir + path.sep)) {
    return NextResponse.json({ error: "Invalid path" }, { status: 400 })
  }

  await writeFile(destPath, buffer)

  return NextResponse.json({
    // Served through a controlled download route rather than statically from
    // the app origin. That route is responsible for setting
    // `Content-Type: <detectedMime>` and
    // `Content-Disposition: attachment; filename="..."`.
    url: `/api/uploads/${randomName}`,
    size: buffer.length,
  })
}