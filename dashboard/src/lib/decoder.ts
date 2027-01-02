/**
 * Safe client-side payload decoder (CyberChef-lite) for SOC investigations.
 * Handles Base64, PowerShell UTF-16LE Base64, Hex, URL encoding, and JWT inspection.
 */

export type DecodeMode = "base64" | "powershell_b64" | "hex" | "url" | "jwt";

function base64ToBytes(input: string): Uint8Array {
  const normalized = input.trim().replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized.padEnd(normalized.length + ((4 - (normalized.length % 4)) % 4), "=");
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

export function decodePayload(mode: DecodeMode, raw: string): string {
  const input = raw.trim();
  if (!input) return "";

  if (mode === "url") {
    return decodeURIComponent(input);
  }

  if (mode === "base64") {
    return new TextDecoder().decode(base64ToBytes(input));
  }

  if (mode === "powershell_b64") {
    const bytes = base64ToBytes(input);
    return new TextDecoder("utf-16le").decode(bytes);
  }

  if (mode === "hex") {
    const cleaned = input.replace(/[\s:0x\\]+/gi, "");
    if (!cleaned || cleaned.length % 2 !== 0 || !/^[0-9a-f]+$/i.test(cleaned)) {
      throw new Error("Invalid hex string");
    }
    const bytes = new Uint8Array(cleaned.length / 2);
    for (let i = 0; i < cleaned.length; i += 2) {
      bytes[i / 2] = Number.parseInt(cleaned.slice(i, i + 2), 16);
    }
    return new TextDecoder().decode(bytes);
  }

  const parts = input.split(".");
  if (parts.length < 2) throw new Error("JWT must contain header.payload");
  const header = JSON.parse(new TextDecoder().decode(base64ToBytes(parts[0])));
  const payload = JSON.parse(new TextDecoder().decode(base64ToBytes(parts[1])));
  return JSON.stringify({ header, payload }, null, 2);
}
