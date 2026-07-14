import { NextResponse } from "next/server"
import { writeFile, mkdir } from "fs/promises"
import path from "path"
import { randomUUID } from "crypto"

// Allowlisted extensions and their expected MIME types
const ALLOWED_EXTENSIONS: Record<string, string[]> = {
  ".png": ["image/png"],
  ".jpg": ["image/jpeg"],
  ".jpeg": ["image/jpeg"],
  ".gif": ["image/gif"],
  ".webp": ["image/webp"],
  ".pdf": ["application/pdf"],
}

const MAX_FILE_SIZE = 10 * 1024 * 1024 // 10 MB

// Validate magic bytes against the claimed extension/MIME type
function validateMagicBytes(buffer: Buffer, ext: string): boolean {
  if (buffer.length < 4) return false

  switch (ext) {
    case ".png":
      return (
        buffer[0] === 0x89 &&
        buffer[1] === 0x50 &&
        buffer[2] === 0x4e &&
        buffer[3] === 0x47
      )
    case ".jpg":
    case ".jpeg":
      return buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff
    case ".gif":
      return (
        buffer[0] === 0x47 &&
        buffer[1] === 0x49 &&
        buffer[2] === 0x46 &&
        buffer[3] === 0x38
      )
    case ".webp":
      return (
        buffer.length >= 12 &&
        buffer[0] === 0x52 &&
        buffer[1] === 0x49 &&
        buffer[2] === 0x46 &&
        buffer[3] === 0x46 &&
        buffer[8] === 0x57 &&
        buffer[9] === 0x45 &&
        buffer[10] === 0x42 &&
        buffer[11] === 0x50
      )
    case ".pdf":
      return (
        buffer[0] === 0x25 &&
        buffer[1] === 0x50 &&
        buffer[2] === 0x44 &&
        buffer[3] === 0x46
      )
    default:
      return false
  }
}

export async function POST(request: Request) {
  const formData = await request.formData()
  const file = formData.get("file") as File

  if (!file) {
    return NextResponse.json({ error: "No file provided" }, { status: 400 })
  }

  if (file.size > MAX_FILE_SIZE) {
    return NextResponse.json({ error: "File too large" }, { status: 400 })
  }

  // Strip any path components from the client-supplied filename
  const originalName = path.basename(file.name || "")
  const ext = path.extname(originalName).toLowerCase()

  // Enforce extension allowlist
  const allowedMimes = ALLOWED_EXTENSIONS[ext]
  if (!allowedMimes) {
    return NextResponse.json(
      { error: "File extension not allowed" },
      { status: 400 }
    )
  }

  // Validate claimed MIME type against allowlist
  if (file.type && !allowedMimes.includes(file.type)) {
    return NextResponse.json(
      { error: "File MIME type does not match extension" },
      { status: 400 }
    )
  }

  const bytes = await file.arrayBuffer()
  const buffer = Buffer.from(bytes)

  // Validate magic bytes to ensure content matches extension
  if (!validateMagicBytes(buffer, ext)) {
    return NextResponse.json(
      { error: "File content does not match extension" },
      { status: 400 }
    )
  }

  // Generate a server-side unique filename to prevent collisions/overwrites
  const safeFilename = `${randomUUID()}${ext}`

  const uploadDir = path.join(process.cwd(), "public", "uploads")
  await mkdir(uploadDir, { recursive: true })

  const destPath = path.join(uploadDir, safeFilename)
  // Defense-in-depth: ensure resolved path is still within uploadDir
  if (!destPath.startsWith(uploadDir + path.sep)) {
    return NextResponse.json({ error: "Invalid file path" }, { status: 400 })
  }

  await writeFile(destPath, buffer)

  return NextResponse.json({
    url: `/uploads/${safeFilename}`,
    size: buffer.length,
  })
}