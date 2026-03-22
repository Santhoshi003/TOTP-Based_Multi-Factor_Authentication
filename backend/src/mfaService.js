const crypto = require("crypto");

function generateSecret() {
  return crypto.randomBytes(20).toString("hex");
}

function hashRecoveryCode(code) {
  return crypto.createHash("sha256").update(code).digest("hex");
}

function generateRecoveryCodes() {
  const codes = [];

  for (let i = 0; i < 10; i++) {
    const code = crypto.randomBytes(4).toString("hex");
    codes.push(code);
  }

  return codes;
}

module.exports = {
  generateSecret,
  generateRecoveryCodes,
  hashRecoveryCode
};