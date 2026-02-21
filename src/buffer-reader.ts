/**
 * BufferReader: a cursor-based reader over a Buffer for parsing Bitcoin binary data.
 * All multi-byte integers are little-endian per Bitcoin protocol.
 */
export class BufferReader {
  private buf: Buffer;
  private pos: number;

  constructor(buf: Buffer) {
    this.buf = buf;
    this.pos = 0;
  }

  get offset(): number {
    return this.pos;
  }

  get length(): number {
    return this.buf.length;
  }

  get remaining(): number {
    return this.buf.length - this.pos;
  }

  readUInt8(): number {
    this.ensureAvailable(1);
    const val = this.buf[this.pos];
    this.pos += 1;
    return val;
  }

  readUInt16LE(): number {
    this.ensureAvailable(2);
    const val = this.buf.readUInt16LE(this.pos);
    this.pos += 2;
    return val;
  }

  readUInt32LE(): number {
    this.ensureAvailable(4);
    const val = this.buf.readUInt32LE(this.pos);
    this.pos += 4;
    return val;
  }

  readInt32LE(): number {
    this.ensureAvailable(4);
    const val = this.buf.readInt32LE(this.pos);
    this.pos += 4;
    return val;
  }

  readUInt64LE(): bigint {
    this.ensureAvailable(8);
    const val = this.buf.readBigUInt64LE(this.pos);
    this.pos += 8;
    return val;
  }

  readBytes(n: number): Buffer {
    this.ensureAvailable(n);
    const slice = this.buf.subarray(this.pos, this.pos + n);
    this.pos += n;
    return Buffer.from(slice);
  }

  /**
   * Read a Bitcoin CompactSize (varint) unsigned integer.
   * https://en.bitcoin.it/wiki/Protocol_documentation#Variable_length_integer
   */
  readCompactSize(): number {
    const first = this.readUInt8();
    if (first < 0xfd) return first;
    if (first === 0xfd) return this.readUInt16LE();
    if (first === 0xfe) return this.readUInt32LE();
    // 0xff -> 8 bytes
    const val = this.readUInt64LE();
    if (val > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new Error('CompactSize value too large');
    }
    return Number(val);
  }

  peek(n: number): Buffer {
    this.ensureAvailable(n);
    return Buffer.from(this.buf.subarray(this.pos, this.pos + n));
  }

  skip(n: number): void {
    this.ensureAvailable(n);
    this.pos += n;
  }

  isFinished(): boolean {
    return this.pos >= this.buf.length;
  }

  sliceFrom(start: number): Buffer {
    return Buffer.from(this.buf.subarray(start, this.pos));
  }

  private ensureAvailable(n: number): void {
    if (this.pos + n > this.buf.length) {
      throw new Error(
        `Read past end of buffer: need ${n} bytes at offset ${this.pos}, ` +
        `but buffer length is ${this.buf.length}`
      );
    }
  }
}
