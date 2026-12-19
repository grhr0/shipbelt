import { looksBinary } from "@shipbelt/core";

const decoder = new TextDecoder("utf-8");

/** The file's text, or `null` for binary content. Invalid UTF-8 is replaced, not fatal. */
export function decodeText(bytes: Uint8Array): string | null {
  const text = decoder.decode(bytes);
  return looksBinary(text) ? null : text;
}
