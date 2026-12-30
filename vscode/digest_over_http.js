// SHA-1 and SHA-256 for VS Code on a page that is not secure, where a browser
// has no `crypto.subtle`. The build puts this at the start of the workbench.
const digestOverHttp = (() => {
  const rotate = (word, bits) => (word << bits) | (word >>> (32 - bits));

  // The constants of SHA-256 come from the cube roots of the first 64 primes.
  const isPrime = (number) => {
    for (let divisor = 2; divisor * divisor <= number; divisor++) {
      if (number % divisor === 0) return false;
    }
    return true;
  };
  const constants = [];
  for (let number = 2; constants.length < 64; number++) {
    if (isPrime(number)) constants.push((Math.cbrt(number) * 2 ** 32) | 0);
  }

  const sha1 = {
    start: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0],
    words: new Int32Array(80),
    extend: (words, i) =>
      rotate(words[i - 3] ^ words[i - 8] ^ words[i - 14] ^ words[i - 16], 1),
    round([a, b, c, d, e], word, i) {
      let mixed;
      if (i < 20) mixed = ((b & c) | (~b & d)) + 0x5a827999;
      else if (i < 40) mixed = (b ^ c ^ d) + 0x6ed9eba1;
      else if (i < 60) mixed = ((b & c) | (b & d) | (c & d)) + 0x8f1bbcdc;
      else mixed = (b ^ c ^ d) + 0xca62c1d6;

      return [(rotate(a, 5) + mixed + e + word) | 0, a, rotate(b, 30), c, d];
    },
  };

  const sha256 = {
    start: [
      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c,
      0x1f83d9ab, 0x5be0cd19,
    ],
    words: new Int32Array(64),
    extend(words, i) {
      const near = words[i - 2];
      const far = words[i - 15];
      return (
        words[i - 16] +
        words[i - 7] +
        (rotate(far, 25) ^ rotate(far, 14) ^ (far >>> 3)) +
        (rotate(near, 15) ^ rotate(near, 13) ^ (near >>> 10))
      );
    },
    round([a, b, c, d, e, f, g, h], word, i) {
      const first =
        h +
        (rotate(e, 26) ^ rotate(e, 21) ^ rotate(e, 7)) +
        ((e & f) ^ (~e & g)) +
        constants[i] +
        word;
      const second =
        (rotate(a, 30) ^ rotate(a, 19) ^ rotate(a, 10)) +
        ((a & b) ^ (a & c) ^ (b & c));

      return [(first + second) | 0, a, b, c, (d + first) | 0, e, f, g];
    },
  };

  // Takes and gives the same as `crypto.subtle.digest`.
  return async (name, data) => {
    const subtle = globalThis.crypto.subtle;
    if (subtle) return subtle.digest(name, data);

    const { start, words, extend, round } =
      name.toLowerCase() === "sha-1" ? sha1 : sha256;
    const bytes = ArrayBuffer.isView(data)
      ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
      : new Uint8Array(data);

    // It goes in blocks of 64 bytes. After the data comes a single bit, and the
    // last block ends with how many bits there were.
    const blocks = new DataView(
      new ArrayBuffer(Math.ceil((bytes.length + 9) / 64) * 64),
    );
    new Uint8Array(blocks.buffer).set(bytes);
    blocks.setUint8(bytes.length, 0x80);
    blocks.setBigUint64(blocks.byteLength - 8, BigInt(bytes.length) * 8n);

    let total = start;
    for (let block = 0; block < blocks.byteLength; block += 64) {
      let state = total;
      for (let i = 0; i < words.length; i++) {
        words[i] = i < 16 ? blocks.getInt32(block + i * 4) : extend(words, i);
        state = round(state, words[i], i);
      }
      total = total.map((word, i) => (word + state[i]) | 0);
    }

    const digest = new DataView(new ArrayBuffer(total.length * 4));
    total.forEach((word, i) => digest.setInt32(i * 4, word));
    return digest.buffer;
  };
})();
