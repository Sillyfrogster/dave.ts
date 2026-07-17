const UINT32_MAX = 0xffff_ffff;
const ULEB128_RADIX = 0x80;
const ULEB128_VALUE_MASK = 0x7f;
const UINT32_ULEB128_MAX_BYTES = 5;

export function encodeUleb128(value: number): Uint8Array {
  if (!Number.isInteger(value) || value < 0 || value > UINT32_MAX) {
    throw new RangeError("ULEB128 value must be an unsigned 32-bit integer");
  }

  const bytes: number[] = [];
  let remaining = value;

  do {
    let byte = remaining % ULEB128_RADIX;
    remaining = Math.floor(remaining / ULEB128_RADIX);

    if (remaining !== 0) {
      byte |= ULEB128_RADIX;
    }

    bytes.push(byte);
  } while (remaining !== 0);

  return Uint8Array.from(bytes);
}

export function decodeUleb128(
  input: Uint8Array,
  offset = 0,
  end = input.length,
): { value: number; bytesRead: number } {
  validateBounds(input, offset, end);

  let value = 0;

  for (let index = 0; index < UINT32_ULEB128_MAX_BYTES; index += 1) {
    const position = offset + index;
    if (position >= end) {
      throw new RangeError("ULEB128 value is truncated");
    }

    const byte = input[position]!;
    const payload = byte & ULEB128_VALUE_MASK;

    if (index === UINT32_ULEB128_MAX_BYTES - 1 && payload > 0x0f) {
      throw new RangeError("ULEB128 value exceeds uint32");
    }

    value += payload * 2 ** (index * 7);

    if ((byte & ULEB128_RADIX) === 0) {
      if (index > 0 && payload === 0) {
        throw new RangeError("ULEB128 value is not canonically encoded");
      }

      return { value, bytesRead: index + 1 };
    }
  }

  throw new RangeError("ULEB128 value exceeds uint32");
}

function validateBounds(input: Uint8Array, offset: number, end: number): void {
  if (!Number.isInteger(offset) || offset < 0 || offset > input.length) {
    throw new RangeError("ULEB128 offset is outside the input");
  }

  if (!Number.isInteger(end) || end < offset || end > input.length) {
    throw new RangeError("ULEB128 end is outside the input");
  }
}
