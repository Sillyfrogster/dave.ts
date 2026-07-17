/** Reads primitive values without crossing a caller-defined byte range. */
export class BoundedReader {
  readonly #end: number;
  readonly #input: Uint8Array;
  #offset: number;

  constructor(input: Uint8Array, offset = 0, end = input.length) {
    if (!Number.isInteger(offset) || offset < 0 || offset > input.length) {
      throw new RangeError("Reader offset is outside the input");
    }

    if (!Number.isInteger(end) || end < offset || end > input.length) {
      throw new RangeError("Reader end is outside the input");
    }

    this.#input = input;
    this.#offset = offset;
    this.#end = end;
  }

  get offset(): number {
    return this.#offset;
  }

  get remaining(): number {
    return this.#end - this.#offset;
  }

  readUint8(): number {
    this.#require(1);
    const value = this.#input[this.#offset]!;
    this.#offset += 1;
    return value;
  }

  readUint16BE(): number {
    this.#require(2);
    const first = this.#input[this.#offset]!;
    const second = this.#input[this.#offset + 1]!;
    this.#offset += 2;
    return first * 0x100 + second;
  }

  readUint32BE(): number {
    this.#require(4);
    const first = this.#input[this.#offset]!;
    const second = this.#input[this.#offset + 1]!;
    const third = this.#input[this.#offset + 2]!;
    const fourth = this.#input[this.#offset + 3]!;
    this.#offset += 4;

    return (
      first * 0x100_0000 + second * 0x1_0000 + third * 0x100 + fourth
    );
  }

  readBytes(length: number): Uint8Array {
    if (!Number.isInteger(length) || length < 0) {
      throw new RangeError("Read length must be a non-negative integer");
    }

    this.#require(length);
    const start = this.#offset;
    this.#offset += length;
    return this.#input.subarray(start, this.#offset);
  }

  #require(length: number): void {
    if (length > this.remaining) {
      throw new RangeError("Read exceeds the bounded input");
    }
  }
}
