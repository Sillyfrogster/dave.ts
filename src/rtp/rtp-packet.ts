const RTP_VERSION = 2;
const HEADER_BYTES = 12;
const EXTENSION_PREAMBLE_BYTES = 4;
const EXTENSION_WORD_BYTES = 4;
const CSRC_BYTES = 4;

const VERSION_SHIFT = 6;
const PADDING_FLAG = 0x20;
const EXTENSION_FLAG = 0x10;
const CSRC_COUNT_MASK = 0x0f;
const MARKER_FLAG = 0x80;
const PAYLOAD_TYPE_MASK = 0x7f;

const OPUS_PAYLOAD_TYPE = 0x78;

const UINT16_MAX = 0xffff;
const UINT32_MAX = 0xffff_ffff;

/**
 * Local resource limits, not protocol maximums. A real Opus packet is at
 * most 1275 bytes. The payload bound leaves room for DAVE framing overhead.
 */
const MAX_OPUS_PAYLOAD_BYTES = 4096;
const MAX_RTP_PACKET_BYTES = 0xffff;

export interface OpusRtpPacketFields {
  readonly payload: Uint8Array;
  readonly sequence: number;
  readonly ssrc: number;
  readonly timestamp: number;
}

/** Splits an RTP packet at the unencrypted `rtpsize` prefix. */
export interface DecodedRtpPacket {
  readonly body: Uint8Array;
  readonly extensionWords: number;
  readonly prefix: Uint8Array;
  readonly hasMarker: boolean;
  readonly hasPadding: boolean;
  readonly payloadType: number;
  readonly sequence: number;
  readonly ssrc: number;
  readonly timestamp: number;
  readonly unencryptedPrefixBytes: number;
}

export function encodeOpusRtpPacket(fields: OpusRtpPacketFields): Uint8Array {
  const sequence = requireUint(fields.sequence, UINT16_MAX, "sequence");
  const timestamp = requireUint(fields.timestamp, UINT32_MAX, "timestamp");
  const ssrc = requireUint(fields.ssrc, UINT32_MAX, "ssrc");

  if (!(fields.payload instanceof Uint8Array)) {
    throw new RangeError("RTP payload must be bytes");
  }

  if (
    fields.payload.byteLength === 0 ||
    fields.payload.byteLength > MAX_OPUS_PAYLOAD_BYTES
  ) {
    throw new RangeError("RTP payload length is outside the supported range");
  }

  const packet = new Uint8Array(HEADER_BYTES + fields.payload.byteLength);
  const view = new DataView(packet.buffer);
  packet[0] = RTP_VERSION << VERSION_SHIFT;
  packet[1] = OPUS_PAYLOAD_TYPE;
  view.setUint16(2, sequence, false);
  view.setUint32(4, timestamp, false);
  view.setUint32(8, ssrc, false);
  packet.set(fields.payload, HEADER_BYTES);
  return packet;
}

/** Returns owned packet fields or throws `RangeError` for malformed input. */
export function decodeRtpPacket(packet: Uint8Array): DecodedRtpPacket {
  if (!(packet instanceof Uint8Array)) {
    throw new RangeError("RTP packet must be bytes");
  }

  if (
    packet.byteLength < HEADER_BYTES ||
    packet.byteLength > MAX_RTP_PACKET_BYTES
  ) {
    throw new RangeError("RTP packet length is outside the supported range");
  }

  const input = Uint8Array.from(packet);
  const view = new DataView(input.buffer);
  const firstByte = input[0]!;

  if (firstByte >> VERSION_SHIFT !== RTP_VERSION) {
    throw new RangeError("RTP packet version must be 2");
  }

  const hasExtension = (firstByte & EXTENSION_FLAG) !== 0;
  const csrcCount = firstByte & CSRC_COUNT_MASK;
  const preambleOffset = HEADER_BYTES + csrcCount * CSRC_BYTES;
  const unencryptedPrefixBytes =
    preambleOffset + (hasExtension ? EXTENSION_PREAMBLE_BYTES : 0);

  if (input.byteLength < unencryptedPrefixBytes) {
    throw new RangeError("RTP packet header is truncated");
  }

  const extensionWords = hasExtension
    ? view.getUint16(preambleOffset + 2, false)
    : 0;
  const bodyBytes = input.byteLength - unencryptedPrefixBytes;

  if (bodyBytes < extensionWords * EXTENSION_WORD_BYTES) {
    throw new RangeError(
      "RTP packet body is shorter than its declared extension data",
    );
  }

  return {
    body: input.slice(unencryptedPrefixBytes),
    extensionWords,
    hasMarker: (input[1]! & MARKER_FLAG) !== 0,
    hasPadding: (firstByte & PADDING_FLAG) !== 0,
    payloadType: input[1]! & PAYLOAD_TYPE_MASK,
    prefix: input.slice(0, unencryptedPrefixBytes),
    sequence: view.getUint16(2, false),
    ssrc: view.getUint32(8, false),
    timestamp: view.getUint32(4, false),
    unencryptedPrefixBytes,
  };
}

/** Removes RTP extension data and padding from a decrypted body. */
export function extractDecryptedRtpPayload(
  plaintext: Uint8Array,
  packet: Pick<DecodedRtpPacket, "extensionWords" | "hasPadding">,
): Uint8Array {
  if (!(plaintext instanceof Uint8Array)) {
    throw new RangeError("Decrypted RTP body must be bytes");
  }

  const skip = packet.extensionWords * EXTENSION_WORD_BYTES;
  if (plaintext.byteLength < skip) {
    throw new RangeError(
      "Decrypted RTP body is shorter than its extension data",
    );
  }

  let end = plaintext.byteLength;
  if (packet.hasPadding) {
    if (end === skip) {
      throw new RangeError("Decrypted RTP body has no padding count byte");
    }

    const paddingBytes = plaintext[end - 1]!;
    if (paddingBytes === 0 || end - skip < paddingBytes) {
      throw new RangeError("Decrypted RTP padding count is invalid");
    }

    end -= paddingBytes;
  }

  if (end <= skip) {
    throw new RangeError("Decrypted RTP body contains no media payload");
  }

  return plaintext.slice(skip, end);
}

function requireUint(value: number, maximum: number, name: string): number {
  if (!Number.isSafeInteger(value) || value < 0 || value > maximum) {
    throw new RangeError(`RTP ${name} is outside the supported range`);
  }

  return value;
}
