import { isIpLiteral } from "./ip.ts"

export type TcpConnection = {
  write: (data: Uint8Array) => Promise<void>
  read: () => Promise<Uint8Array | null>
  close: () => Promise<void>
}

export type TcpConnector = (
  hostname: string,
  port: number,
  timeoutMs: number,
) => Promise<TcpConnection>

const MAX_TLS_RECORD_BYTES = 16 * 1024
const MAX_TLS_HANDSHAKE_BYTES = 1024 * 1024

const TLS12_CIPHER_SUITES = [
  0xc02b, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
  0xc02f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
  0xc02c, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
  0xc030, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
  0xcca9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
  0xcca8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
  0xc013, // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
  0xc014, // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
  0xc009, // TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
  0xc00a, // TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA
  0x009c, // TLS_RSA_WITH_AES_128_GCM_SHA256
  0x009d, // TLS_RSA_WITH_AES_256_GCM_SHA384
  0x002f, // TLS_RSA_WITH_AES_128_CBC_SHA
  0x0035, // TLS_RSA_WITH_AES_256_CBC_SHA
]

function u16(v: number): number[] {
  return [(v >> 8) & 0xff, v & 0xff]
}

function u24(v: number): number[] {
  return [(v >> 16) & 0xff, (v >> 8) & 0xff, v & 0xff]
}

export function buildTls12ClientHello(hostname: string): Uint8Array {
  const hostBytes = new TextEncoder().encode(hostname)
  const random = new Uint8Array(32)
  crypto.getRandomValues(random)

  const extSni = isIpLiteral(hostname)
    ? []
    : (() => {
        const sniEntry = [0x00, ...u16(hostBytes.length), ...hostBytes]
        const sniList = [...u16(sniEntry.length), ...sniEntry]
        return [0x00, 0x00, ...u16(sniList.length), ...sniList]
      })()

  const groups = [0x00, 0x1d, 0x00, 0x17, 0x00, 0x18] // x25519, secp256r1, secp384r1
  const extGroups = [0x00, 0x0a, ...u16(groups.length + 2), ...u16(groups.length), ...groups]

  const extPointFormats = [0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]

  const sigAlgs = [
    0x04,
    0x03, // ecdsa_secp256r1_sha256
    0x05,
    0x03, // ecdsa_secp384r1_sha384
    0x08,
    0x04, // rsa_pss_rsae_sha256
    0x08,
    0x05, // rsa_pss_rsae_sha384
    0x08,
    0x06, // rsa_pss_rsae_sha512
    0x04,
    0x01, // rsa_pkcs1_sha256
    0x05,
    0x01, // rsa_pkcs1_sha384
    0x06,
    0x01, // rsa_pkcs1_sha512
  ]
  const extSigAlgs = [0x00, 0x0d, ...u16(sigAlgs.length + 2), ...u16(sigAlgs.length), ...sigAlgs]

  const extensions = [...extSni, ...extGroups, ...extPointFormats, ...extSigAlgs]
  const cipherBytes = TLS12_CIPHER_SUITES.flatMap((c) => u16(c))

  const body = [
    0x03,
    0x03, // TLS 1.2
    ...random,
    0x00, // session_id length = 0
    ...u16(cipherBytes.length),
    ...cipherBytes,
    0x01,
    0x00, // compression methods: null
    ...u16(extensions.length),
    ...extensions,
  ]

  const handshake = [0x01, ...u24(body.length), ...body]
  const record = [0x16, 0x03, 0x01, ...u16(handshake.length), ...handshake]
  return new Uint8Array(record)
}

function concatBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length)
  out.set(a, 0)
  out.set(b, a.length)
  return out
}

function parseCertificateHandshake(payload: Uint8Array): Uint8Array[] {
  if (payload.length < 3) throw new Error("Truncated Certificate handshake message")
  const totalLen = (payload[0]! << 16) | (payload[1]! << 8) | payload[2]!
  const end = 3 + totalLen
  if (end !== payload.length)
    throw new Error("Certificate list length does not match handshake payload")
  const certs: Uint8Array[] = []
  let pos = 3
  while (pos < end) {
    if (pos + 3 > end) throw new Error("Truncated certificate length prefix")
    const len = (payload[pos]! << 16) | (payload[pos + 1]! << 8) | payload[pos + 2]!
    pos += 3
    if (len === 0) throw new Error("Empty certificate in TLS chain")
    if (pos + len > end) throw new Error("Truncated certificate DER body")
    certs.push(payload.slice(pos, pos + len))
    pos += len
  }
  return certs
}

const TLS_ALERT_NAMES: Record<number, string> = {
  0: "close_notify",
  10: "unexpected_message",
  20: "bad_record_mac",
  40: "handshake_failure",
  42: "bad_certificate",
  47: "illegal_parameter",
  48: "unknown_ca",
  49: "access_denied",
  50: "decode_error",
  51: "decrypt_error",
  70: "protocol_version",
  71: "insufficient_security",
  80: "internal_error",
  86: "inappropriate_fallback",
  90: "user_canceled",
  109: "missing_extension",
  110: "unsupported_extension",
  112: "unrecognized_name",
  116: "certificate_required",
  120: "no_application_protocol",
}

function formatTlsAlertError(desc: number): string {
  const name = TLS_ALERT_NAMES[desc]
  if (desc === 70) {
    return "TLS alert received from server (code 70 protocol_version): server does not support TLS 1.2; run the openssl command below to inspect TLS 1.3"
  }
  return name
    ? `TLS alert received from server (code ${desc} ${name})`
    : `TLS alert received from server (code ${desc})`
}

async function readTlsCertificates(
  conn: TcpConnection,
  hostname: string,
  deadline: number,
): Promise<Uint8Array[]> {
  await conn.write(buildTls12ClientHello(hostname))

  let recordBuf: Uint8Array = new Uint8Array(0)
  let handshakeBuf: Uint8Array = new Uint8Array(0)
  let alertBuf: Uint8Array = new Uint8Array(0)

  let bytesReceived = 0
  while (Date.now() < deadline) {
    const chunk = await conn.read()
    if (chunk === null) {
      throw new Error("Connection closed before receiving TLS Certificate message")
    }
    bytesReceived += chunk.length
    if (bytesReceived > MAX_TLS_HANDSHAKE_BYTES) {
      throw new Error("TLS handshake exceeded 1 MiB")
    }
    if (chunk.length === 0) continue

    recordBuf = concatBytes(recordBuf, chunk)

    while (recordBuf.length >= 5) {
      const contentType = recordBuf[0]!
      const recLen = (recordBuf[3]! << 8) | recordBuf[4]!
      if (recLen > MAX_TLS_RECORD_BYTES) throw new Error("TLS record exceeded 16 KiB")
      if (recordBuf.length < 5 + recLen) break
      const recPayload = recordBuf.subarray(5, 5 + recLen)
      recordBuf = recordBuf.subarray(5 + recLen)

      if (contentType === 0x14) {
        throw new Error("Server entered encrypted handshake before sending a cleartext Certificate")
      }
      if (contentType === 0x15) {
        alertBuf = concatBytes(alertBuf, recPayload)
        while (alertBuf.length >= 2) {
          const level = alertBuf[0]!
          const alertDesc = alertBuf[1]!
          alertBuf = alertBuf.subarray(2)
          if (level === 1 && alertDesc !== 0) {
            continue
          }
          throw new Error(formatTlsAlertError(alertDesc))
        }
      }
      if (contentType === 0x16) {
        handshakeBuf = concatBytes(handshakeBuf, recPayload)
        while (handshakeBuf.length >= 4) {
          const hsType = handshakeBuf[0]!
          const hsLen = (handshakeBuf[1]! << 16) | (handshakeBuf[2]! << 8) | handshakeBuf[3]!
          if (hsLen > MAX_TLS_HANDSHAKE_BYTES) {
            throw new Error("TLS handshake message exceeded 1 MiB")
          }
          if (handshakeBuf.length < 4 + hsLen) break
          const hsPayload = handshakeBuf.subarray(4, 4 + hsLen)
          handshakeBuf = handshakeBuf.subarray(4 + hsLen)

          if (hsType === 0x0b) {
            const certs = parseCertificateHandshake(hsPayload)
            if (certs.length === 0) {
              throw new Error("Server sent an empty TLS certificate chain")
            }
            return certs
          }
          if (hsType === 0x0e) {
            throw new Error("Server finished TLS hello without sending a certificate")
          }
        }
      }
    }
  }

  throw new Error("TLS handshake timed out")
}

export async function probeTlsCertificates(
  hostname: string,
  port: number,
  connector: TcpConnector,
  timeoutMs = 8000,
): Promise<Uint8Array[]> {
  const deadline = Date.now() + timeoutMs
  const conn = await connector(hostname, port, Math.max(1, deadline - Date.now()))
  const remainingMs = deadline - Date.now()
  if (remainingMs <= 0) {
    await conn.close().catch(() => {})
    throw new Error("TLS handshake timed out")
  }
  let timer: ReturnType<typeof setTimeout> | undefined
  try {
    return await Promise.race([
      readTlsCertificates(conn, hostname, deadline),
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error("TLS handshake timed out")), remainingMs)
      }),
    ])
  } finally {
    clearTimeout(timer)
    await conn.close().catch(() => {})
  }
}
