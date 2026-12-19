import { Inflate } from "fflate";

/** One file in a ZIP, as described by its central directory. */
export interface ZipEntry {
  name: string;
  flags: number;
  method: number;
  compressedSize: number;
  /** Declared uncompressed size. */
  size: number;
  /** Offset of the local file header. */
  offset: number;
}

export class NotZipError extends Error {}

const u16 = (d: Uint8Array, o: number) => (d[o] ?? 0) | ((d[o + 1] ?? 0) << 8);
const u32 = (d: Uint8Array, o: number) => (u16(d, o) | (u16(d, o + 2) << 16)) >>> 0;
const u64 = (d: Uint8Array, o: number) => u32(d, o) + u32(d, o + 4) * 2 ** 32;

const EOCD = 0x06054b50;
const ZIP64_LOCATOR = 0x07064b50;
const ZIP64_EOCD = 0x06064b50;
const CENTRAL = 0x02014b50;
const LOCAL = 0x04034b50;
const MAX32 = 0xffffffff;

/**
 * Read the list of files from the ZIP's central directory without unpacking anything,
 * so declared sizes can be checked before any data is inflated.
 */
export function readZipEntries(data: Uint8Array): ZipEntry[] {
  let eocd = -1;
  const stop = Math.max(0, data.length - 22 - 0xffff);
  for (let i = data.length - 22; i >= stop; i--) {
    if (u32(data, i) === EOCD) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) throw new NotZipError("No ZIP end record");
  let count = u16(data, eocd + 10);
  let offset = u32(data, eocd + 16);
  if (eocd >= 20 && u32(data, eocd - 20) === ZIP64_LOCATOR) {
    const z = u64(data, eocd - 12);
    if (z + 56 <= data.length && u32(data, z) === ZIP64_EOCD) {
      count = u64(data, z + 32);
      offset = u64(data, z + 48);
    }
  }
  const decoder = new TextDecoder();
  const entries: ZipEntry[] = [];
  let p = offset;
  for (let i = 0; i < count; i++) {
    if (p + 46 > data.length || u32(data, p) !== CENTRAL) throw new NotZipError("Broken ZIP directory");
    const flags = u16(data, p + 8);
    const method = u16(data, p + 10);
    let compressedSize = u32(data, p + 20);
    let size = u32(data, p + 24);
    const nameLength = u16(data, p + 28);
    const extraLength = u16(data, p + 30);
    const commentLength = u16(data, p + 32);
    let local = u32(data, p + 42);
    const name = decoder.decode(data.subarray(p + 46, p + 46 + nameLength));
    if (size === MAX32 || compressedSize === MAX32 || local === MAX32) {
      // ZIP64: the real values are in extra field 0x0001, in this order, only for fields set to 0xFFFFFFFF.
      for (let e = p + 46 + nameLength, end = e + extraLength; e + 4 <= end; e += 4 + u16(data, e + 2)) {
        if (u16(data, e) !== 1) continue;
        let q = e + 4;
        if (size === MAX32) (size = u64(data, q)), (q += 8);
        if (compressedSize === MAX32) (compressedSize = u64(data, q)), (q += 8);
        if (local === MAX32) local = u64(data, q);
        break;
      }
    }
    entries.push({ name, flags, method, compressedSize, size, offset: local });
    p += 46 + nameLength + extraLength + commentLength;
  }
  return entries;
}

/** Feed the inflater this much compressed data at a time, so a lie about the size is caught early. */
const STEP = 64 * 1024;

/**
 * The bytes of one entry, or `null` when it can't be unpacked safely: encrypted, an
 * unsupported method, or data that unpacks to more than its declared size (a ZIP bomb
 * trick). Memory use never exceeds the declared size plus one step of output.
 */
export function extractZipEntry(data: Uint8Array, entry: ZipEntry): Uint8Array | null {
  if (entry.flags & 1) return null;
  const o = entry.offset;
  if (o + 30 > data.length || u32(data, o) !== LOCAL) return null;
  const start = o + 30 + u16(data, o + 26) + u16(data, o + 28);
  const end = start + entry.compressedSize;
  if (end > data.length) return null;
  const raw = data.subarray(start, end);
  if (entry.method === 0) return entry.compressedSize === entry.size ? raw : null;
  if (entry.method !== 8) return null;

  const out = new Uint8Array(entry.size);
  let written = 0;
  let overflow = false;
  const inflater = new Inflate((chunk) => {
    if (overflow) return;
    if (written + chunk.length > out.length) {
      overflow = true;
      return;
    }
    out.set(chunk, written);
    written += chunk.length;
  });
  try {
    if (raw.length === 0) inflater.push(raw, true);
    for (let i = 0; i < raw.length && !overflow; i += STEP) {
      inflater.push(raw.subarray(i, i + STEP), i + STEP >= raw.length);
    }
  } catch {
    return null;
  }
  return overflow || written !== entry.size ? null : out;
}
