# Security

`dave.ts` is experimental. It has not completed an independent security
review. Do not use it for production voice traffic yet.

## Report a vulnerability

Use the private vulnerability reporting form in the repository Security tab.
Do not open a public issue.

Include the affected version, the impact, and a small reproduction when
possible.

## Scope

The library protects encoded Opus audio inside an authenticated Discord voice
connection. It does not authenticate SSRC mapping or replace Discord transport
encryption.
