const DECIMAL_SNOWFLAKE = /^(?:0|[1-9][0-9]{0,19})$/;
const UINT64_MAX = 0xffff_ffff_ffff_ffffn;

export function parseSnowflake(value: string): bigint {
  if (!DECIMAL_SNOWFLAKE.test(value)) {
    throw new RangeError(
      "Discord snowflake must be a canonical unsigned decimal string",
    );
  }

  const parsed = BigInt(value);
  if (parsed > UINT64_MAX) {
    throw new RangeError("Discord snowflake exceeds uint64");
  }

  return parsed;
}

export function encodeSnowflakeBigEndian(value: string): Uint8Array {
  return encodeSnowflake(value, false);
}

export function encodeSnowflakeLittleEndian(value: string): Uint8Array {
  return encodeSnowflake(value, true);
}

function encodeSnowflake(value: string, littleEndian: boolean): Uint8Array {
  const output = new Uint8Array(8);
  new DataView(output.buffer).setBigUint64(
    0,
    parseSnowflake(value),
    littleEndian,
  );
  return output;
}
