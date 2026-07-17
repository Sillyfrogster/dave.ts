const PACKET_BYTES = 74;
const REQUEST_TYPE = 0x1;
const RESPONSE_TYPE = 0x2;
const PAYLOAD_LENGTH = 70;
const SSRC_OFFSET = 4;
const ADDRESS_OFFSET = 8;
const ADDRESS_BYTES = 64;
const PORT_OFFSET = 72;
const UINT32_MAX = 0xffff_ffff;

const PRINTABLE_ASCII_MIN = 0x21;
const PRINTABLE_ASCII_MAX = 0x7e;

export interface IpDiscoveryResponse {
  readonly address: string;
  readonly port: number;
  readonly ssrc: number;
}

/** Returns a complete 74-byte IP discovery request. */
export function encodeIpDiscoveryRequest(ssrc: number): Uint8Array {
  if (!Number.isSafeInteger(ssrc) || ssrc < 0 || ssrc > UINT32_MAX) {
    throw new RangeError(
      "IP discovery ssrc must be an unsigned 32-bit integer",
    );
  }

  const packet = new Uint8Array(PACKET_BYTES);
  const view = new DataView(packet.buffer);
  view.setUint16(0, REQUEST_TYPE, false);
  view.setUint16(2, PAYLOAD_LENGTH, false);
  view.setUint32(SSRC_OFFSET, ssrc, false);
  return packet;
}

/** Decodes a complete response or throws `RangeError`. */
export function decodeIpDiscoveryResponse(
  packet: Uint8Array,
): IpDiscoveryResponse {
  if (!(packet instanceof Uint8Array)) {
    throw new RangeError("IP discovery response must be bytes");
  }

  if (packet.byteLength !== PACKET_BYTES) {
    throw new RangeError(
      `IP discovery response must contain exactly ${PACKET_BYTES} bytes`,
    );
  }

  const input = Uint8Array.from(packet);
  const view = new DataView(input.buffer);

  if (view.getUint16(0, false) !== RESPONSE_TYPE) {
    throw new RangeError("IP discovery packet is not a response");
  }

  if (view.getUint16(2, false) !== PAYLOAD_LENGTH) {
    throw new RangeError(
      `IP discovery response length field must be ${PAYLOAD_LENGTH}`,
    );
  }

  const port = view.getUint16(PORT_OFFSET, false);
  if (port === 0) {
    throw new RangeError("IP discovery response port must be nonzero");
  }

  return {
    address: decodeAddress(input),
    port,
    ssrc: view.getUint32(SSRC_OFFSET, false),
  };
}

function decodeAddress(input: Uint8Array): string {
  const field = input.subarray(ADDRESS_OFFSET, ADDRESS_OFFSET + ADDRESS_BYTES);
  const terminator = field.indexOf(0);

  if (terminator === 0) {
    throw new RangeError("IP discovery response address is empty");
  }

  if (terminator === -1) {
    throw new RangeError(
      "IP discovery response address is not null-terminated",
    );
  }

  for (let index = 0; index < terminator; index += 1) {
    const byte = field[index]!;
    if (byte < PRINTABLE_ASCII_MIN || byte > PRINTABLE_ASCII_MAX) {
      throw new RangeError(
        "IP discovery response address contains a non-printable byte",
      );
    }
  }

  for (let index = terminator + 1; index < ADDRESS_BYTES; index += 1) {
    if (field[index] !== 0) {
      throw new RangeError(
        "IP discovery response address has data after the terminator",
      );
    }
  }

  return String.fromCharCode(...field.subarray(0, terminator));
}
