export { DaveError, type DaveErrorCode } from "./errors.js";
export {
  encodeVoiceGatewayClientMessage,
  type VoiceGatewayClientCommand,
} from "./gateway/client-payloads.js";
export {
  decodeRtpPacket,
  encodeOpusRtpPacket,
  extractDecryptedRtpPayload,
  type DecodedRtpPacket,
  type OpusRtpPacketFields,
} from "./rtp/rtp-packet.js";
export {
  createVoiceRtpCryptor,
  type VoiceEncryptionMode,
  type VoiceRtpCryptor,
  type VoiceRtpCryptorOptions,
  type VoiceRtpDecryptResult,
} from "./rtp/transport-cryptor.js";
export { createDaveSession } from "./session/dave-session.js";
export {
  type DaveControlEffect,
  type DaveControlNotice,
  type DaveControlResult,
  type DaveGatewayDispatch,
  type DaveGatewayWrite,
  type DaveMediaDropReason,
  type DaveOpusResult,
  type DaveOpusTransform,
  type DaveSession,
  type DaveSessionOptions,
} from "./session/types.js";
export {
  decodeIpDiscoveryResponse,
  encodeIpDiscoveryRequest,
  type IpDiscoveryResponse,
} from "./udp/ip-discovery.js";
export { createDaveVoiceConnection } from "./voice/dave-voice-connection.js";
export {
  type DaveVoiceConnection,
  type DaveVoiceConnectionOptions,
  type DaveVoiceConnectionResult,
  type DaveVoiceGatewayMessage,
  type DaveVoiceGatewayWrite,
} from "./voice/types.js";
export {
  DAVE_MAX_PROTOCOL_VERSION,
  type DaveProtocolVersion,
} from "./version.js";
