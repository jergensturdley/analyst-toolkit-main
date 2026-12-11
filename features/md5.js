// MD5 (RFC 1321) in plain JS for the File Hashing tab. Web Crypto has no MD5.
//
// Streaming: `SocMD5.create()` returns a hasher whose update() walks 64-byte
// blocks straight out of the caller's buffer (only a <64-byte tail is ever
// copied), so hashing a 200 MB ArrayBuffer does not allocate a second 200 MB
// copy. `hashArrayBuffer` feeds the buffer in chunks through views and yields
// to the event loop between chunks so the popup stays responsive.
//
// MD5 is for IOC lookup only (VirusTotal, MalwareBazaar still index it); it is
// not collision resistant and must not be used for integrity decisions.
(function (root) {
  'use strict';

  // Per-round left-rotate amounts and the sine-derived constants K[i].
  const S = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21
  ];
  const K = new Int32Array(64);
  for (let i = 0; i < 64; i++) K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296) | 0;

  const DEFAULT_CHUNK = 4 * 1024 * 1024;

  // Tag checks, not instanceof: buffers may come from another realm (frames,
  // workers, test vm contexts) whose ArrayBuffer is a different constructor.
  const tagOf = (v) => Object.prototype.toString.call(v);
  function toBytes(input) {
    if (input instanceof Uint8Array) return input;
    const tag = tagOf(input);
    if (tag === '[object ArrayBuffer]' || tag === '[object SharedArrayBuffer]') return new Uint8Array(input);
    if (ArrayBuffer.isView(input)) return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
    if (typeof input === 'string') return new TextEncoder().encode(input);
    throw new TypeError('SocMD5: expected string, ArrayBuffer or typed array');
  }

  function Hasher() {
    this.state = new Int32Array([0x67452301, 0xefcdab89 | 0, 0x98badcfe | 0, 0x10325476]);
    this.tail = new Uint8Array(64);
    this.tailLen = 0;
    this.bytes = 0; // total length; Number is exact up to 2^53
    this.words = new Int32Array(16);
    this.done = false;
  }

  // One 64-byte block starting at `off` in `b`.
  Hasher.prototype._block = function (b, off) {
    const X = this.words;
    for (let i = 0; i < 16; i++) {
      const j = off + i * 4;
      X[i] = b[j] | (b[j + 1] << 8) | (b[j + 2] << 16) | (b[j + 3] << 24);
    }
    const st = this.state;
    let a = st[0], bb = st[1], c = st[2], d = st[3];
    for (let i = 0; i < 64; i++) {
      let f, g;
      if (i < 16) { f = (bb & c) | (~bb & d); g = i; }
      else if (i < 32) { f = (d & bb) | (~d & c); g = (5 * i + 1) & 15; }
      else if (i < 48) { f = bb ^ c ^ d; g = (3 * i + 5) & 15; }
      else { f = c ^ (bb | ~d); g = (7 * i) & 15; }
      const tmp = d;
      d = c;
      c = bb;
      const sum = (a + f + K[i] + X[g]) | 0;
      bb = (bb + ((sum << S[i]) | (sum >>> (32 - S[i])))) | 0;
      a = tmp;
    }
    st[0] = (st[0] + a) | 0;
    st[1] = (st[1] + bb) | 0;
    st[2] = (st[2] + c) | 0;
    st[3] = (st[3] + d) | 0;
  };

  Hasher.prototype.update = function (input) {
    if (this.done) throw new Error('SocMD5: update() after digest()');
    const b = toBytes(input);
    const len = b.length;
    this.bytes += len;
    let pos = 0;
    if (this.tailLen) {
      const take = Math.min(64 - this.tailLen, len);
      this.tail.set(b.subarray(0, take), this.tailLen);
      this.tailLen += take;
      pos = take;
      if (this.tailLen < 64) return this;
      this._block(this.tail, 0);
      this.tailLen = 0;
    }
    for (; pos + 64 <= len; pos += 64) this._block(b, pos);
    if (pos < len) {
      this.tail.set(b.subarray(pos), 0);
      this.tailLen = len - pos;
    }
    return this;
  };

  Hasher.prototype.digestHex = function () {
    if (!this.done) {
      const bitLenLo = (this.bytes * 8) >>> 0;
      const bitLenHi = Math.floor(this.bytes / 0x20000000) >>> 0;
      const pad = new Uint8Array(this.tailLen < 56 ? 64 : 128);
      pad.set(this.tail.subarray(0, this.tailLen));
      pad[this.tailLen] = 0x80;
      const n = pad.length;
      for (let i = 0; i < 4; i++) {
        pad[n - 8 + i] = (bitLenLo >>> (8 * i)) & 0xff;
        pad[n - 4 + i] = (bitLenHi >>> (8 * i)) & 0xff;
      }
      this._block(pad, 0);
      if (n === 128) this._block(pad, 64);
      this.done = true;
    }
    let hex = '';
    for (let i = 0; i < 4; i++) {
      const w = this.state[i];
      for (let j = 0; j < 4; j++) hex += ((w >>> (8 * j)) & 0xff).toString(16).padStart(2, '0');
    }
    return hex;
  };

  function create() { return new Hasher(); }

  function hash(input) { return create().update(input).digestHex(); }

  // Chunked hash of a whole buffer: views only, no copy. onProgress(done, total).
  async function hashArrayBuffer(buffer, opts = {}) {
    const bytes = toBytes(buffer);
    const chunk = Math.max(64, (opts.chunkSize | 0) || DEFAULT_CHUNK);
    const yieldFn = typeof opts.yieldFn === 'function'
      ? opts.yieldFn
      : () => new Promise((resolve) => setTimeout(resolve, 0));
    const h = create();
    for (let off = 0; off < bytes.length; off += chunk) {
      h.update(bytes.subarray(off, Math.min(off + chunk, bytes.length)));
      if (typeof opts.onProgress === 'function') opts.onProgress(Math.min(off + chunk, bytes.length), bytes.length);
      if (off + chunk < bytes.length) await yieldFn();
    }
    return h.digestHex();
  }

  const api = Object.freeze({ create, hash, hashArrayBuffer, DEFAULT_CHUNK });
  root.SocMD5 = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
