import { NextResponse } from "next/server"
import { writeFile, mkdir } from "fs/promises"
import path from "path"
import { randomUUID } from "crypto"

// Allowlist of acceptable content-types and their canonical extensions
const ALLOWED_TYPES: Record<string, string> = {
  "image/jpeg": ".jpg",
  "image/png": ".png",
  "image/gif": ".gif",
  "image/webp": ".webp",
}

const MAX_SIZE = 10 * 1024 * 1024 // 10 MB

export async function POST(request: Request) {
  const formData = await request.formData()
  const file = formData.get("file") as File

  if (!file) {
    return NextResponse.json({ error: "No file provided" }, { status: 400 })
  }

  // Validate content-type against allowlist
  const contentType = file.type
  const extension = ALLOWED_TYPES[contentType]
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

  const uploadDir = path.join(process.cwd(), "public", "uploads")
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
    url: `/uploads/${filename}`,
    size: buffer.length,
  })
}