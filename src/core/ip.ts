export function parseIpv4Bytes(host: string): [number, number, number, number] | null {
  const parts = host.split(".")
  if (parts.length !== 4) return null
  const out: number[] = []
  for (const part of parts) {
    if (!/^(?:0|[1-9]\d{0,2})$/.test(part)) return null
    const num = Number(part)
    if (num < 0 || num > 255) return null
    out.push(num)
  }
  return [out[0]!, out[1]!, out[2]!, out[3]!]
}

function parseIpv6Groups(tokens: string[], allowTrailingV4: boolean): number[] | null {
  const groups: number[] = []
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i]!
    if (allowTrailingV4 && i === tokens.length - 1 && token.includes(".")) {
      const v4 = parseIpv4Bytes(token)
      if (!v4) return null
      groups.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3])
    } else {
      if (!/^[0-9a-fA-F]{1,4}$/.test(token)) return null
      groups.push(Number.parseInt(token, 16))
    }
  }
  return groups
}

export function parseIpv6Bytes(rawHost: string): Uint8Array | null {
  const host = rawHost.startsWith("[") && rawHost.endsWith("]") ? rawHost.slice(1, -1) : rawHost
  if (!host.includes(":") || host.includes("%")) return null
  if (host.startsWith(":") && !host.startsWith("::")) return null
  if (host.endsWith(":") && !host.endsWith("::")) return null

  const halves = host.split("::")
  if (halves.length > 2) return null

  const leftRaw = halves[0] ? halves[0].split(":") : []
  const rightRaw = halves.length === 2 && halves[1] ? halves[1].split(":") : []

  const left = parseIpv6Groups(leftRaw, halves.length === 1 || rightRaw.length === 0)
  const right = parseIpv6Groups(rightRaw, true)
  if (!left || !right) return null

  let groups: number[]
  if (halves.length === 2) {
    const missing = 8 - (left.length + right.length)
    if (missing < 1) return null
    groups = [...left, ...Array<number>(missing).fill(0), ...right]
  } else {
    if (left.length !== 8) return null
    groups = left
  }

  const bytes = new Uint8Array(16)
  for (let i = 0; i < 8; i++) {
    bytes[i * 2] = (groups[i]! >> 8) & 0xff
    bytes[i * 2 + 1] = groups[i]! & 0xff
  }
  return bytes
}

export function isIpLiteral(hostname: string): boolean {
  return parseIpv4Bytes(hostname) !== null || parseIpv6Bytes(hostname) !== null
}

function isPrivateOrReservedIpv4Octets(a: number, b: number, c: number, _d: number): boolean {
  if (a === 0) return true
  if (a === 10) return true
  if (a === 100 && (b & 0xc0) === 64) return true
  if (a === 127) return true
  if (a === 169 && b === 254) return true
  if (a === 172 && b >= 16 && b <= 31) return true
  if (a === 192 && b === 0 && c === 0) return true
  if (a === 192 && b === 0 && c === 2) return true
  if (a === 192 && b === 168) return true
  if (a === 198 && (b === 18 || b === 19)) return true
  if (a === 198 && b === 51 && c === 100) return true
  if (a === 203 && b === 0 && c === 113) return true
  if (a >= 224) return true
  return false
}

export function isPrivateOrReservedIp(ip: string): boolean {
  const v4 = parseIpv4Bytes(ip)
  if (v4) {
    return isPrivateOrReservedIpv4Octets(v4[0], v4[1], v4[2], v4[3])
  }
  const v6 = parseIpv6Bytes(ip)
  if (!v6) return true

  const first10Zero = v6.subarray(0, 10).every((b) => b === 0)
  if (first10Zero && v6[10] === 0 && v6[11] === 0) {
    const restZero = v6.subarray(12, 15).every((b) => b === 0)
    if (restZero && (v6[15] === 0 || v6[15] === 1)) return true
  }
  if (first10Zero && v6[10] === 0xff && v6[11] === 0xff) {
    return isPrivateOrReservedIpv4Octets(v6[12]!, v6[13]!, v6[14]!, v6[15]!)
  }
  if (v6[0] === 0x00 && v6[1] === 0x64 && v6[2] === 0xff && v6[3] === 0x9b) {
    if (v6[4] === 0x00 && v6[5] === 0x01) return true
    if (v6.subarray(4, 12).every((b) => b === 0)) {
      return isPrivateOrReservedIpv4Octets(v6[12]!, v6[13]!, v6[14]!, v6[15]!)
    }
  }
  if ((v6[0]! & 0xfe) === 0xfc) return true
  if (v6[0] === 0xfe && (v6[1]! & 0xc0) === 0x80) return true
  if (v6[0] === 0xfe && (v6[1]! & 0xc0) === 0xc0) return true
  if (v6[0] === 0xff) return true
  if (v6[0] === 0x20 && v6[1] === 0x01 && v6[2] === 0x0d && v6[3] === 0xb8) return true
  if (v6[0] === 0x01 && v6[1] === 0x00 && v6.subarray(2, 8).every((b) => b === 0)) return true
  return false
}
