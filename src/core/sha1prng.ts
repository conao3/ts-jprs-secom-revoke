function rotl32(x: number, n: number): number {
  return ((x << n) | (x >>> (32 - n))) >>> 0
}

export function sha1(input: Uint8Array): Uint8Array {
  const bitLen = input.length * 8
  const paddedLen = Math.ceil((input.length + 9) / 64) * 64
  const buf = new Uint8Array(paddedLen)
  buf.set(input)
  buf[input.length] = 0x80

  const view = new DataView(buf.buffer)
  const hi = Math.floor(bitLen / 0x100000000)
  const lo = bitLen >>> 0
  view.setUint32(paddedLen - 8, hi, false)
  view.setUint32(paddedLen - 4, lo, false)

  let h0 = 0x67452301
  let h1 = 0xefcdab89
  let h2 = 0x98badcfe
  let h3 = 0x10325476
  let h4 = 0xc3d2e1f0

  const w = new Uint32Array(80)

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(offset + i * 4, false)
    }
    for (let i = 16; i < 80; i++) {
      w[i] = rotl32(w[i - 3]! ^ w[i - 8]! ^ w[i - 14]! ^ w[i - 16]!, 1)
    }

    let a = h0
    let b = h1
    let c = h2
    let d = h3
    let e = h4

    for (let i = 0; i < 80; i++) {
      let f = 0
      let k = 0
      if (i < 20) {
        f = (b & c) | (~b & d)
        k = 0x5a827999
      } else if (i < 40) {
        f = b ^ c ^ d
        k = 0x6ed9eba1
      } else if (i < 60) {
        f = (b & c) | (b & d) | (c & d)
        k = 0x8f1bbcdc
      } else {
        f = b ^ c ^ d
        k = 0xca62c1d6
      }
      const temp = (rotl32(a, 5) + f + e + k + w[i]!) >>> 0
      e = d
      d = c
      c = rotl32(b, 30)
      b = a
      a = temp
    }

    h0 = (h0 + a) >>> 0
    h1 = (h1 + b) >>> 0
    h2 = (h2 + c) >>> 0
    h3 = (h3 + d) >>> 0
    h4 = (h4 + e) >>> 0
  }

  const digest = new Uint8Array(20)
  const out = new DataView(digest.buffer)
  out.setUint32(0, h0, false)
  out.setUint32(4, h1, false)
  out.setUint32(8, h2, false)
  out.setUint32(12, h3, false)
  out.setUint32(16, h4, false)
  return digest
}

function toSignedByte(b: number): number {
  return b >= 128 ? b - 256 : b
}

function updateJavaSha1PrngState(state: Uint8Array, output: Uint8Array): void {
  let last = 1
  let zf = false
  for (let i = 0; i < state.length; i++) {
    const v = toSignedByte(state[i]!) + toSignedByte(output[i]!) + last
    const t = v & 0xff
    zf = zf || state[i] !== t
    state[i] = t
    last = v >> 8
  }
  if (!zf) {
    state[0] = (state[0]! + 1) & 0xff
  }
}

export type Sha1PrngState = {
  state: Uint8Array | null
  remainder: Uint8Array | null
  remCount: number
}

export function createJavaSha1Prng(seed?: Uint8Array): Sha1PrngState {
  const prng: Sha1PrngState = {
    state: null,
    remainder: null,
    remCount: 0,
  }
  if (seed) {
    setJavaSha1PrngSeed(prng, seed)
  }
  return prng
}

export function setJavaSha1PrngSeed(prng: Sha1PrngState, seed: Uint8Array): void {
  if (prng.state !== null) {
    const combined = new Uint8Array(prng.state.length + seed.length)
    combined.set(prng.state, 0)
    combined.set(seed, prng.state.length)
    prng.state = sha1(combined)
  } else {
    prng.state = sha1(seed)
  }
  prng.remainder = null
  prng.remCount = 0
}

export function nextJavaSha1PrngBytes(prng: Sha1PrngState, length: number): Uint8Array {
  if (prng.state === null) {
    throw new Error("SHA1PRNG must be explicitly seeded before generating deterministic bytes")
  }
  const result = new Uint8Array(length)
  let index = 0

  if (prng.remainder !== null && prng.remCount > 0) {
    let remPos = prng.remainder.length - prng.remCount
    while (index < length && prng.remCount > 0) {
      result[index] = prng.remainder[remPos]!
      index += 1
      remPos += 1
      prng.remCount -= 1
    }
  }

  while (index < length) {
    const output = sha1(prng.state)
    updateJavaSha1PrngState(prng.state, output)
    const take = Math.min(output.length, length - index)
    result.set(output.subarray(0, take), index)
    index += take
    if (take < output.length) {
      prng.remainder = output
      prng.remCount = output.length - take
    }
  }

  return result
}

export function longToJavaSeedBytes(epochMs: bigint): Uint8Array {
  const buf = new Uint8Array(8)
  const view = new DataView(buf.buffer)
  // Matches OpenJDK SecureRandom.longToByteArray(long), which encodes little-endian.
  view.setBigInt64(0, epochMs, true)
  return buf
}

export function stringToUtf8SeedBytes(text: string): Uint8Array {
  return new TextEncoder().encode(text)
}

export type GeneratedSerial = {
  index: number
  serialHex: string
  serialDecimal: string
}

export function generatePredictableSerialStream(
  seedBytes: Uint8Array,
  count: number,
): GeneratedSerial[] {
  const prng = createJavaSha1Prng(seedBytes)
  const items: GeneratedSerial[] = []
  for (let i = 1; i <= count; i++) {
    const bytes = nextJavaSha1PrngBytes(prng, 16)
    bytes[0] = bytes[0]! & 0x7f
    let hex = ""
    for (let j = 0; j < bytes.length; j++) {
      hex += bytes[j]!.toString(16).padStart(2, "0").toUpperCase()
    }
    items.push({
      index: i,
      serialHex: hex,
      serialDecimal: BigInt(`0x${hex}`).toString(10),
    })
  }
  return items
}
