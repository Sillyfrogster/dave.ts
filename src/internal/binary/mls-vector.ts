const MLS_VECTOR_MAX_BYTES = 0x3fff_ffff;

export interface MlsVectorLength {
  readonly bytesRead: 1 | 2 | 4;
  readonly value: number;
}

export interface DecodedMlsVector {
  readonly bytesRead: number;
  readonly value: Uint8Array;
}

export function encodeMlsVectorLength(value: number): Uint8Array {
  assertMlsVectorLength(value);

  if (value < 0x40) {
    return Uint8Array.of(value);
  }

  if (value < 0x4000) {
    return Uint8Array.of(0x40 | Math.floor(value / 0x100), value & 0xff);
  }

  return Uint8Array.of(
    0x80 | Math.floor(value / 0x100_0000),
    Math.floor(value / 0x1_0000) & 0xff,
    Math.floor(value / 0x100) & 0xff,
    value & 0xff,
  );
}

/**
 * Decodes one canonical RFC 9420 vector length inside explicit bounds.
 *
 * `maximumValue` is mandatory so every remote-input caller chooses a local
 * allocation and work limit instead of silently accepting the RFC maximum.
 */
export function decodeMlsVectorLength(
  input: Uint8Array,
  maximumValue: number,
  offset = 0,
  end = input.length,
): MlsVectorLength {
  validateBounds(input, offset, end);
  assertMlsVectorLength(maximumValue, "maximumValue");

  if (offset === end) {
    throw new RangeError("MLS vector length is truncated");
  }

  const first = input[offset]!;
  const prefix = first >>> 6;
  const bytesRead = 2 ** prefix;

  if (bytesRead === 8) {
    throw new RangeError("MLS vector length has the reserved 11 prefix");
  }

  if (bytesRead > end - offset) {
    throw new RangeError("MLS vector length is truncated");
  }

  let value = first & 0x3f;
  for (let index = 1; index < bytesRead; index += 1) {
    value = value * 0x100 + input[offset + index]!;
  }

  if (
    (bytesRead === 2 && value < 0x40) ||
    (bytesRead === 4 && value < 0x4000)
  ) {
    throw new RangeError("MLS vector length is not canonically encoded");
  }

  if (value > maximumValue) {
    throw new RangeError("MLS vector exceeds the configured byte limit");
  }

  return {
    bytesRead: bytesRead as 1 | 2 | 4,
    value,
  };
}

export function encodeMlsVector(value: Uint8Array): Uint8Array {
  const header = encodeMlsVectorLength(value.byteLength);
  const output = new Uint8Array(header.byteLength + value.byteLength);
  output.set(header);
  output.set(value, header.byteLength);
  return output;
}

/** Returns a view of `input`. Callers must copy it before retaining it. */
export function decodeMlsVector(
  input: Uint8Array,
  maximumValue: number,
  offset = 0,
  end = input.length,
): DecodedMlsVector {
  const decodedLength = decodeMlsVectorLength(
    input,
    maximumValue,
    offset,
    end,
  );
  const valueOffset = offset + decodedLength.bytesRead;

  if (decodedLength.value > end - valueOffset) {
    throw new RangeError("MLS vector is truncated");
  }

  return {
    bytesRead: decodedLength.bytesRead + decodedLength.value,
    value: input.subarray(valueOffset, valueOffset + decodedLength.value),
  };
}

function assertMlsVectorLength(value: number, name = "value"): void {
  if (
    !Number.isInteger(value) ||
    value < 0 ||
    value > MLS_VECTOR_MAX_BYTES
  ) {
    throw new RangeError(
      `${name} must be an integer between 0 and ${MLS_VECTOR_MAX_BYTES}`,
    );
  }
}

function validateBounds(input: Uint8Array, offset: number, end: number): void {
  if (!Number.isInteger(offset) || offset < 0 || offset > input.length) {
    throw new RangeError("MLS vector offset is outside the input");
  }

  if (!Number.isInteger(end) || end < offset || end > input.length) {
    throw new RangeError("MLS vector end is outside the input");
  }
}
