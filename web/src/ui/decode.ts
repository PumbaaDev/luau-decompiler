// Pasted text to bytes. Local only, with the size limit checked before allocating.
import { MAX_INPUT_BYTES } from '../wasm/loader.ts';

export type PasteMode = 'auto' | 'hex' | 'base64';

/** Longest paste worth looking at: hex with separators needs several characters per byte. */
export const MAX_PASTE_CHARS = MAX_INPUT_BYTES * 8;

const tooBig = () => new Error('decoded input would exceed the 2 MiB limit');

// Two passes over the string; splitting into tokens would allocate one entry per byte.
function hexDigits(text: string): string {
  return (
    text
      // A lone "0x3" token is one byte, so its prefix becomes a leading zero.
      .replace(/(?<![^\s,;])0x(?=[0-9a-f](?![^\s,;]))/gi, '0')
      // Every other prefix ("0x0b030x..." glued tokens too) and all separators go.
      .replace(/0x|[\s,;]+/gi, '')
  );
}

export function decodePasted(input: string, mode: PasteMode): Uint8Array {
  if (input.length > MAX_PASTE_CHARS) throw tooBig();
  const compact = input.replace(/\s+/g, '');
  if (!compact) throw new Error('nothing to decode');
  const hex = mode === 'base64' ? '' : hexDigits(input);
  const isHex = hex.length > 0 && hex.length % 2 === 0 && /^[0-9a-f]+$/i.test(hex);

  if (mode === 'hex' || (mode === 'auto' && isHex)) {
    if (!isHex) throw new Error('not valid hex (odd length or a non-hex character)');
    if (hex.length / 2 > MAX_INPUT_BYTES) throw tooBig();
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
    return bytes;
  }

  const body = compact.replace(/-/g, '+').replace(/_/g, '/').replace(/={1,2}$/, '');
  if (!/^[A-Za-z0-9+/]+$/.test(body) || body.length % 4 === 1) throw new Error('not valid base64 or hex');
  if (Math.floor((body.length * 3) / 4) > MAX_INPUT_BYTES) throw tooBig();
  const raw = atob(body);
  const bytes = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
  return bytes;
}
