export interface DerNode {
  tag: number
  start: number
  headerLength: number
  contentStart: number
  end: number
  raw: Buffer
  content: Buffer
}

export const MAX_DER_BYTES = 1024 * 1024

export function derLength(size: number): Buffer {
  if (!Number.isSafeInteger(size) || size < 0) throw new Error('DER_LENGTH_INVALID')
  if (size < 128) return Buffer.from([size])
  const raw = Buffer.alloc(Math.ceil(size.toString(2).length / 8))
  let value = size
  for (let index = raw.length - 1; index >= 0; index -= 1) {
    raw[index] = value & 0xff
    value = Math.floor(value / 256)
  }
  return Buffer.concat([Buffer.from([0x80 | raw.length]), raw])
}

export function der(tag: number, ...content: Array<Buffer | Uint8Array>): Buffer {
  const body = Buffer.concat(content.map((item) => Buffer.from(item)))
  return Buffer.concat([Buffer.from([tag]), derLength(body.length), body])
}

export const sequence = (...items: Buffer[]) => der(0x30, ...items)
export const set = (...items: Buffer[]) => der(0x31, ...items)
export const nullValue = () => der(0x05)
export const octetString = (value: Buffer) => der(0x04, value)
export const boolean = (value: boolean) => der(0x01, Buffer.from([value ? 0xff : 0]))
export const enumerated = (value: number) => der(0x0a, integerContent(value))
export const ia5String = (value: string) => der(0x16, Buffer.from(value, 'ascii'))
export const utf8String = (value: string) => der(0x0c, Buffer.from(value, 'utf8'))
export const printableString = (value: string) => der(0x13, Buffer.from(value, 'ascii'))

export function bitString(value: Buffer, unused = 0): Buffer {
  if (unused < 0 || unused > 7) throw new Error('DER_BIT_STRING_INVALID')
  return der(0x03, Buffer.from([unused]), value)
}

export function integerContent(value: number | bigint): Buffer {
  let current = BigInt(value)
  if (current < 0) throw new Error('DER_NEGATIVE_INTEGER_UNSUPPORTED')
  const bytes: number[] = []
  do {
    bytes.unshift(Number(current & 0xffn))
    current >>= 8n
  } while (current > 0n)
  if (bytes[0] & 0x80) bytes.unshift(0)
  return Buffer.from(bytes)
}

export function integer(value: number | bigint): Buffer {
  return der(0x02, integerContent(value))
}

export function oid(value: string): Buffer {
  const parts = value.split('.').map(Number)
  if (parts.length < 2 || parts.some((part) => !Number.isSafeInteger(part) || part < 0)
    || parts[0] > 2 || (parts[0] < 2 && parts[1] > 39)) throw new Error('DER_OID_INVALID')
  const encoded: number[] = []
  let first = parts[0] * 40 + parts[1]
  const all = [first, ...parts.slice(2)]
  for (const initial of all) {
    let part = initial
    const chunk = [part & 0x7f]
    part = Math.floor(part / 128)
    while (part > 0) {
      chunk.push(0x80 | (part & 0x7f))
      part = Math.floor(part / 128)
    }
    encoded.push(...chunk.reverse())
  }
  return der(0x06, Buffer.from(encoded))
}

export function decodeOid(content: Buffer): string {
  if (!content.length) throw new Error('DER_OID_EMPTY')
  const values: number[] = []
  let value = 0
  for (let index = 0; index < content.length; index += 1) {
    const byte = content[index]
    if (index > 0 && value === 0 && byte === 0x80) throw new Error('DER_OID_NON_CANONICAL')
    value = value * 128 + (byte & 0x7f)
    if (!Number.isSafeInteger(value)) throw new Error('DER_OID_TOO_LARGE')
    if (!(byte & 0x80)) {
      values.push(value)
      value = 0
    } else if (index === content.length - 1) throw new Error('DER_OID_TRUNCATED')
  }
  if (!values.length) throw new Error('DER_OID_INVALID')
  const first = values.shift()!
  const firstArc = first < 40 ? 0 : first < 80 ? 1 : 2
  return [firstArc, first - firstArc * 40, ...values].join('.')
}

export function readNode(input: Buffer, offset = 0): DerNode {
  if (input.length > MAX_DER_BYTES || offset < 0 || offset + 2 > input.length) throw new Error('DER_TRUNCATED')
  const start = offset
  const tag = input[offset++]
  if ((tag & 0x1f) === 0x1f) throw new Error('DER_HIGH_TAG_UNSUPPORTED')
  const first = input[offset++]
  let length = first
  if (first & 0x80) {
    const count = first & 0x7f
    if (count === 0) throw new Error('DER_INDEFINITE_LENGTH')
    if (count > 4 || offset + count > input.length) throw new Error('DER_LENGTH_INVALID')
    if (input[offset] === 0) throw new Error('DER_LENGTH_NON_CANONICAL')
    length = 0
    for (let index = 0; index < count; index += 1) length = length * 256 + input[offset++]
    if (length < 128) throw new Error('DER_LENGTH_NON_CANONICAL')
  }
  const contentStart = offset
  const end = contentStart + length
  if (end > input.length) throw new Error('DER_TRUNCATED')
  return {
    tag, start, headerLength: contentStart - start, contentStart, end,
    raw: input.subarray(start, end), content: input.subarray(contentStart, end),
  }
}

export function expectTag(input: Buffer, offset: number, tag: number): DerNode {
  const node = readNode(input, offset)
  if (node.tag !== tag) throw new Error(`DER_TAG_MISMATCH: expected ${tag}, got ${node.tag}`)
  return node
}

export function children(node: DerNode, constructedTag?: number): DerNode[] {
  if (constructedTag !== undefined && node.tag !== constructedTag) throw new Error('DER_TAG_MISMATCH')
  if (!(node.tag & 0x20)) throw new Error('DER_NOT_CONSTRUCTED')
  const result: DerNode[] = []
  let offset = 0
  while (offset < node.content.length) {
    const child = readNode(node.content, offset)
    result.push(child)
    offset = child.end
  }
  return result
}

export function exactNode(input: Buffer, tag?: number): DerNode {
  const node = readNode(input)
  if (node.end !== input.length || (tag !== undefined && node.tag !== tag)) throw new Error('DER_TRAILING_OR_TAG_MISMATCH')
  return node
}

export function decodeInteger(node: DerNode): bigint {
  if (node.tag !== 0x02 || !node.content.length) throw new Error('DER_INTEGER_INVALID')
  if (node.content[0] & 0x80) throw new Error('DER_NEGATIVE_INTEGER')
  if (node.content.length > 1 && node.content[0] === 0 && !(node.content[1] & 0x80)) throw new Error('DER_INTEGER_NON_CANONICAL')
  let value = 0n
  for (const byte of node.content) value = (value << 8n) | BigInt(byte)
  return value
}

export function decodeBitString(node: DerNode): Buffer {
  if (node.tag !== 0x03 || !node.content.length || node.content[0] > 7) throw new Error('DER_BIT_STRING_INVALID')
  if (node.content.length === 1 && node.content[0] !== 0) throw new Error('DER_BIT_STRING_INVALID')
  if (node.content[0] !== 0) throw new Error('DER_UNUSED_BITS_UNSUPPORTED')
  return node.content.subarray(1)
}

function timeString(date: Date): string {
  if (!Number.isFinite(date.getTime())) throw new Error('TIME_INVALID')
  return date.toISOString().replace(/[-:]/g, '').replace('T', '').replace(/\.\d{3}Z$/, 'Z')
}

export function generalizedTime(date: Date): Buffer {
  return der(0x18, Buffer.from(timeString(date), 'ascii'))
}

export function utcTime(date: Date): Buffer {
  const year = date.getUTCFullYear()
  if (year < 1950 || year >= 2050) throw new Error('UTCTIME_RANGE')
  return der(0x17, Buffer.from(timeString(date).slice(2), 'ascii'))
}

export function certificateTime(date: Date): Buffer {
  return date.getUTCFullYear() >= 1950 && date.getUTCFullYear() < 2050 ? utcTime(date) : generalizedTime(date)
}

export function decodeTime(node: DerNode): Date {
  const text = node.content.toString('ascii')
  let iso: string
  if (node.tag === 0x17) {
    const match = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(text)
    if (!match) throw new Error('UTCTIME_INVALID')
    const year = Number(match[1]) + (Number(match[1]) >= 50 ? 1900 : 2000)
    iso = `${year}-${match[2]}-${match[3]}T${match[4]}:${match[5]}:${match[6]}Z`
  } else if (node.tag === 0x18) {
    const match = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(text)
    if (!match) throw new Error('GENERALIZEDTIME_INVALID')
    iso = `${match[1]}-${match[2]}-${match[3]}T${match[4]}:${match[5]}:${match[6]}Z`
  } else throw new Error('TIME_TAG_INVALID')
  const date = new Date(iso)
  if (!Number.isFinite(date.getTime()) || timeString(date) !== (node.tag === 0x18 ? text : `${text.slice(0, 2) < '50' ? '20' : '19'}${text}`)) {
    // Calendar overflow can otherwise normalize into a different valid date.
    if (node.tag === 0x18 || date.toISOString().slice(2).replace(/[-:]/g, '').replace(/\.\d{3}Z$/, 'Z') !== text) throw new Error('TIME_INVALID')
  }
  return date
}

export function pem(label: string, derBytes: Buffer): string {
  const base64 = derBytes.toString('base64')
  return `-----BEGIN ${label}-----\n${base64.match(/.{1,64}/g)?.join('\n') ?? ''}\n-----END ${label}-----\n`
}

export function fromPem(input: string | Buffer, label: string): Buffer {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : input
  const pattern = new RegExp(`-----BEGIN ${label}-----\\s*([A-Za-z0-9+/=\\r\\n]+?)-----END ${label}-----`)
  const match = pattern.exec(text)
  if (!match) throw new Error(`PEM_${label.replaceAll(' ', '_')}_NOT_FOUND`)
  const derBytes = Buffer.from(match[1].replace(/\s/g, ''), 'base64')
  exactNode(derBytes)
  return derBytes
}

export function allPem(input: string | Buffer, label: string): Buffer[] {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : input
  const expression = new RegExp(`-----BEGIN ${label}-----\\s*([A-Za-z0-9+/=\\r\\n]+?)-----END ${label}-----`, 'g')
  return [...text.matchAll(expression)].map((match) => Buffer.from(match[1].replace(/\s/g, ''), 'base64'))
}
