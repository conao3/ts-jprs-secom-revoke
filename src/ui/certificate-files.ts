export const ACCEPTED_EXTENSIONS: readonly string[] = [".pem", ".crt", ".cer", ".txt"]
export const MAX_CERTIFICATE_FILES = 20
export const MAX_CERTIFICATE_FILE_BYTES = 1024 * 1024

export type CertificateFileError =
  | "too_many"
  | "too_large"
  | "unsupported_type"
  | "no_certificate"
  | "unreadable"

export type CertificateFileIssue = { name: string; error: CertificateFileError }

const CERTIFICATE_BLOCK_RE = /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g

function extensionOf(name: string): string {
  const dot = name.lastIndexOf(".")
  return dot < 0 ? "" : name.slice(dot).toLowerCase()
}

/** Returns whether the bytes are exactly one DER SEQUENCE, the outer shape of a certificate. */
function isDerSequence(bytes: Uint8Array): boolean {
  const first = bytes[1]
  if (bytes[0] !== 0x30 || first === undefined) return false
  if (first < 0x80) return bytes.length === 2 + first
  const lengthBytes = first & 0x7f
  if (lengthBytes < 1 || lengthBytes > 3 || bytes.length < 2 + lengthBytes) return false
  let length = 0
  for (const byte of bytes.subarray(2, 2 + lengthBytes)) length = length * 256 + byte
  return bytes.length === 2 + lengthBytes + length
}

export function derToPem(der: Uint8Array): string {
  let binary = ""
  for (const byte of der) binary += String.fromCharCode(byte)
  const lines = btoa(binary).match(/.{1,64}/g) ?? []
  return ["-----BEGIN CERTIFICATE-----", ...lines, "-----END CERTIFICATE-----"].join("\n")
}

/**
 * Converts file contents to checker input. Files with certificate blocks contribute only those
 * blocks, so private keys and tool output never reach the text area. Plain target lists are
 * accepted from .txt files.
 */
export function certificateFileToInput(name: string, bytes: Uint8Array): string | null {
  if (isDerSequence(bytes)) return derToPem(bytes)
  let text: string
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes)
  } catch {
    return null
  }
  const blocks = text.match(CERTIFICATE_BLOCK_RE)
  if (blocks) return blocks.join("\n")
  if (extensionOf(name) !== ".txt" || text.includes("-----BEGIN ")) return null
  return text.trim() || null
}

export async function readCertificateFiles(
  files: readonly Pick<File, "name" | "size" | "arrayBuffer">[],
): Promise<{ text: string; issues: CertificateFileIssue[] }> {
  const parts: string[] = []
  const issues: CertificateFileIssue[] = []
  for (const file of files.slice(0, MAX_CERTIFICATE_FILES)) {
    const { name } = file
    if (!ACCEPTED_EXTENSIONS.includes(extensionOf(name))) {
      issues.push({ name, error: "unsupported_type" })
      continue
    }
    if (file.size > MAX_CERTIFICATE_FILE_BYTES) {
      issues.push({ name, error: "too_large" })
      continue
    }
    try {
      const input = certificateFileToInput(name, new Uint8Array(await file.arrayBuffer()))
      if (input === null) issues.push({ name, error: "no_certificate" })
      else parts.push(input)
    } catch {
      issues.push({ name, error: "unreadable" })
    }
  }
  const firstExcess = files[MAX_CERTIFICATE_FILES]
  if (firstExcess) issues.push({ name: firstExcess.name, error: "too_many" })
  return { text: parts.join("\n"), issues }
}

export function appendInput(current: string, added: string): string {
  const base = current.trimEnd()
  return base ? `${base}\n${added}` : added
}
