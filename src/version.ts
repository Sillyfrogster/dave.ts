/** Identifies the highest DAVE wire protocol version supported by this package. */
export const DAVE_MAX_PROTOCOL_VERSION = 1 as const;

export type DaveProtocolVersion = 0 | typeof DAVE_MAX_PROTOCOL_VERSION;
