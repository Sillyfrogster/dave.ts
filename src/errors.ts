export type DaveErrorCode =
  | "closed"
  | "crypto_unavailable"
  | "gateway_write_failed"
  | "internal"
  | "invalid_configuration"
  | "invalid_gateway_message"
  | "invalid_state";

/** A DAVE failure with a stable code. */
export class DaveError extends Error {
  readonly code: DaveErrorCode;

  constructor(code: DaveErrorCode, message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "DaveError";
    this.code = code;
  }
}
