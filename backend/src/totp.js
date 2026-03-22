const crypto = require("crypto");
const base32 = require("base32.js");

function generateTOTP(secret) {
  const timeStep = Math.floor(Date.now() / 1000 / 30);

  const decoder = new base32.Decoder();
  const key = decoder.write(secret).finalize();

  const buffer = Buffer.alloc(8);
  buffer.writeBigUInt64BE(BigInt(timeStep));

  const hmac = crypto.createHmac("sha1", key).update(buffer).digest();

  const offset = hmac[19] & 0xf;

  const code =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);

  const otp = code % 1000000;

  return otp.toString().padStart(6, "0");
}

module.exports = generateTOTP;