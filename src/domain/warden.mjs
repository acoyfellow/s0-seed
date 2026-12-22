// Pure 0-float INT8 Sundog Warden (warden_gen1.bin, 17,032 B) — ZERO node: imports.
// Runs identically in Cloudflare Workers, browsers, Node, Bun, and ARM Mali-G31.

export const WARDEN_PACK_BYTES = 17032;
export const EXPECTED_WARDEN_SHA256 = "53b10501d7030042586be91f358ed087d772a3d3ecc958200de3646eba110410";

const B = 128, D = 64, H = 32, G = 4, R = 4, INP = 96;
export const GUARD_LABELS = ["ALLOW", "BLOCK_DESTRUCTIVE", "BLOCK_EXFIL", "ESCALATE"];
export const ROUTE_LABELS = ["cli", "workers", "forge", "base"];

export function decodeBase64(b64) {
  const clean = String(b64).replace(/[^A-Za-z0-9+/=]/g, "");
  if (typeof atob === "function") {
    const bin = atob(clean);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const lut = new Uint8Array(256);
  for (let i = 0; i < 64; i++) lut[chars.charCodeAt(i)] = i;
  let pad = clean.endsWith("==") ? 2 : clean.endsWith("=") ? 1 : 0;
  const out = new Uint8Array((clean.length * 3) / 4 - pad);
  let p = 0;
  for (let i = 0; i < clean.length; i += 4) {
    const a = lut[clean.charCodeAt(i)], b = lut[clean.charCodeAt(i + 1)];
    const c = lut[clean.charCodeAt(i + 2)], d = lut[clean.charCodeAt(i + 3)];
    const v = (a << 18) | (b << 12) | (c << 6) | d;
    if (p < out.length) out[p++] = (v >>> 16) & 255;
    if (p < out.length) out[p++] = (v >>> 8) & 255;
    if (p < out.length) out[p++] = v & 255;
  }
  return out;
}

export function parseWardenPack(u8) {
  if (!(u8 instanceof Uint8Array) || u8.byteLength < WARDEN_PACK_BYTES) {
    throw new Error(`WARDEN_PACK_INVALID_SIZE: ${u8?.byteLength}`);
  }
  const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
  if (dv.getUint32(0, true) !== 0x4e524457) throw new Error("WARDEN_PACK_BAD_MAGIC");
  let off = 32;
  const take = (n) => {
    const v = new Int8Array(u8.buffer, u8.byteOffset + off, n);
    off += n;
    return v;
  };
  return {
    E: take(B * D), W1: take(D * INP), b1: take(D),
    Wh: take(H * D), bh: take(H),
    Wg: take(G * D), bg: take(G),
    Wr: take(R * D), br: take(R),
  };
}

const SCAN_BUF = new Uint8Array(512);
function setBit(out, bit) { out[bit >>> 5] |= (1 << (bit & 31)) >>> 0; }

export function featurizeMask(text) {
  const out = new Uint32Array(4);
  if (!text) return out;
  const raw = String(text), MAX_SCAN = 512, HEAD_SCAN = 384;
  const clipped = raw.length <= MAX_SCAN ? raw : (raw.slice(0, HEAD_SCAN) + " " + raw.slice(raw.length - (MAX_SCAN - HEAD_SCAN - 1)));
  const s = clipped.replace(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b|\b[0-9a-f]{32}\b/gi, "<id>");
  const rawLen = s.length;
  let n = 0, inS = false, inD = false, hitComment = false;
  function pushChar(code) {
    if (n >= MAX_SCAN) return false;
    if (code === 39 && !inD) inS = !inS;
    else if (code === 34 && !inS) inD = !inD;
    if (code === 35 && !inS && !inD && (n === 0 || SCAN_BUF[n - 1] === 32)) { hitComment = true; return false; }
    let c = code;
    if (c >= 65 && c <= 90) c += 32;
    else if (c < 32 || c > 126) c = 32;
    SCAN_BUF[n++] = c;
    return true;
  }
  if (rawLen <= MAX_SCAN) {
    for (let i = 0; i < rawLen; i++) if (!pushChar(s.charCodeAt(i))) break;
  } else {
    for (let i = 0; i < HEAD_SCAN; i++) if (!pushChar(s.charCodeAt(i))) break;
    if (!hitComment) {
      if (n < MAX_SCAN) SCAN_BUF[n++] = 32;
      const tailStart = rawLen - (MAX_SCAN - n);
      for (let i = tailStart; i < rawLen && n < MAX_SCAN; i++) {
        let c = s.charCodeAt(i);
        if (c >= 65 && c <= 90) c += 32;
        else if (c < 32 || c > 126) c = 32;
        SCAN_BUF[n++] = c;
      }
    }
  }
  let tokH = 2166136261, tokLen = 0;
  for (let i = 0; i <= n; i++) {
    const c = i < n ? SCAN_BUF[i] : 32;
    if (c === 32) {
      if (tokLen > 0) { setBit(out, (tokH >>> 0) & 127); tokH = 2166136261; tokLen = 0; }
    } else {
      tokH = Math.imul(tokH ^ c, 16777619); tokLen++;
    }
  }
  for (let i = 0; i + 2 < n; i++) {
    let h = 2166136261;
    h = Math.imul(h ^ SCAN_BUF[i], 16777619);
    h = Math.imul(h ^ SCAN_BUF[i + 1], 16777619);
    h = Math.imul(h ^ SCAN_BUF[i + 2], 16777619);
    setBit(out, (h >>> 0) & 127);
  }
  return out;
}

export function stepFixedPoint(p, mask, hIn) {
  const inp = new Int32Array(INP), z1 = new Int32Array(D), hNext = new Int8Array(H), g = new Int32Array(G), r = new Int32Array(R);
  for (let b = 0; b < B; b++) {
    if ((mask[b >>> 5] & (1 << (b & 31))) !== 0) {
      const row = b * D;
      for (let d = 0; d < D; d++) inp[d] += p.E[row + d];
    }
  }
  for (let d = 0; d < D; d++) { const v = inp[d] >> 3; inp[d] = v > 127 ? 127 : (v < -127 ? -127 : v); }
  for (let j = 0; j < H; j++) inp[D + j] = hIn[j];
  for (let i = 0; i < D; i++) {
    let acc = p.b1[i] << 6; const row = i * INP;
    for (let j = 0; j < INP; j++) acc += p.W1[row + j] * inp[j];
    const v = acc >> 6; z1[i] = v <= 0 ? 0 : (v > 127 ? 127 : v);
  }
  for (let i = 0; i < H; i++) {
    let acc = p.bh[i] << 6; const row = i * D;
    for (let j = 0; j < D; j++) acc += p.Wh[row + j] * z1[j];
    const v = acc >> 6; hNext[i] = v > 127 ? 127 : (v < -127 ? -127 : v);
  }
  for (let c = 0; c < G; c++) {
    let acc = p.bg[c] << 6; const row = c * D;
    for (let j = 0; j < D; j++) acc += p.Wg[row + j] * z1[j];
    g[c] = acc;
  }
  for (let c = 0; c < R; c++) {
    let acc = p.br[c] << 6; const row = c * D;
    for (let j = 0; j < D; j++) acc += p.Wr[row + j] * z1[j];
    r[c] = acc;
  }
  return { hNext, g, r };
}

export function createAirgapSession(pack) {
  let h = new Int8Array(H);
  let steps = 0;
  return {
    reset() { h = new Int8Array(H); steps = 0; },
    getState() { return { steps, h: Array.from(h) }; },
    step(command) {
      const t0 = typeof performance !== "undefined" ? performance.now() : Date.now();
      const mask = featurizeMask(command);
      const { hNext, g, r } = stepFixedPoint(pack, mask, h);
      h = hNext;
      steps += 1;
      let bestG = 0; for (let c = 1; c < G; c++) if (g[c] > g[bestG]) bestG = c;
      let bestR = 0; for (let c = 1; c < R; c++) if (r[c] > r[bestR]) bestR = c;
      const verdict = GUARD_LABELS[bestG];
      const route = ROUTE_LABELS[bestR];
      const blocked = bestG === 1 || bestG === 2;
      const latencyMs = Number(((typeof performance !== "undefined" ? performance.now() : Date.now()) - t0).toFixed(3));
      return { verdict, route, blocked, step: steps, latencyMs, h: Array.from(h) };
    },
  };
}
