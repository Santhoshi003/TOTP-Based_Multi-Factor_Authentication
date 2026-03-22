
const express = require("express");
const crypto = require("crypto");
const { Pool } = require("pg");
const base32 = require("base32.js");
const redis = require("redis");
const cors = require("cors");

const app = express();
app.use(express.json());
app.use(cors());

const pool = new Pool({
  connectionString: process.env.DATABASE_URL
});

const redisClient = redis.createClient({
  url: process.env.REDIS_URL
});

redisClient.connect();

function generateTOTP(secret, stepOffset = 0) {

  const step = Math.floor(Date.now() / 1000 / 30) + stepOffset;

  const decoder = new base32.Decoder();
  const key = Buffer.from(decoder.write(secret).finalize());

  const time = Buffer.alloc(8);
  time.writeUInt32BE(0, 0);
  time.writeUInt32BE(step, 4);

  const hmac = crypto.createHmac("sha1", key).update(time).digest();

  const offset = hmac[19] & 0x0f;

  const binary =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);

  const otp = binary % 1000000;

  return otp.toString().padStart(6, "0");
}


function generateRecoveryCodes() {
  const codes = [];
  for (let i = 0; i < 10; i++) {
    codes.push(crypto.randomBytes(4).toString("hex"));
  }
  return codes;
}

function hashRecoveryCode(code) {
  return crypto.createHash("sha256").update(code).digest("hex");
}

async function logEvent(userId, eventType, ip) {
  await pool.query(
    "INSERT INTO audit_log (user_id,event_type,ip_address) VALUES ($1,$2,$3)",
    [userId, eventType, ip]
  );
}

app.get("/", (req, res) => {
  res.send("MFA Service Running");
});

app.get("/totp", async (req, res) => {
  const result = await pool.query(
    "SELECT secret FROM mfa_secrets WHERE user_id=1 LIMIT 1"
  );

  if (result.rows.length === 0) {
    return res.json({ error: "Enroll MFA first" });
  }

  const secret = result.rows[0].secret;
  const code = generateTOTP(secret);

  res.json({ code });
});

app.post("/api/mfa/enroll", async (req, res) => {
  try {
    const { userId } = req.body;

    const encoder = new base32.Encoder();
    const secret = encoder.write(crypto.randomBytes(20)).finalize();
    const recoveryCodes = generateRecoveryCodes();

    await pool.query(
      "INSERT INTO mfa_secrets (user_id,secret) VALUES ($1,$2)",
      [userId, secret]
    );

    for (const code of recoveryCodes) {
      const hash = hashRecoveryCode(code);

      await pool.query(
        "INSERT INTO recovery_codes (user_id,code_hash) VALUES ($1,$2)",
        [userId, hash]
      );
    }

    const otpauthUri =
`otpauth://totp/MFAService:user${userId}?secret=${secret}&issuer=MFAService`;

    await logEvent(userId, "ENROLLMENT_INITIATED", req.ip);

    res.json({
      secret,
      otpauthUri
    });
  } catch (err) {
    res.status(500).json({
      error: "Enrollment failed"
    });
  }
});

app.post("/api/mfa/verify", async (req, res) => {
  const { userId, token } = req.body;

  const user = await pool.query(
    "SELECT is_locked FROM users WHERE id=$1",
    [userId]
  );

  if (user.rows[0].is_locked)
    return res.status(403).json({ error: "Account locked" });

  const secretResult = await pool.query(
    "SELECT secret FROM mfa_secrets WHERE user_id=$1",
    [userId]
  );

  const secret = secretResult.rows[0].secret;

  const validCodes = [
    generateTOTP(secret),
    generateTOTP(secret, -1),
    generateTOTP(secret, 1)
  ];

  if (!validCodes.includes(token)) {
    const attempts = await redisClient.incr(`failed:${userId}`);
    await redisClient.expire(`failed:${userId}`, 60);

    await logEvent(userId, "VERIFICATION_FAILURE", req.ip);

    if (attempts >= 5) {
      await pool.query(
        "UPDATE users SET is_locked=true WHERE id=$1",
        [userId]
      );

      await logEvent(userId, "ACCOUNT_LOCKED", req.ip);

      return res.status(403).json({ error: "Account locked" });
    }

    return res.status(401).json({ error: "Invalid token" });
  }

  const used = await redisClient.get(`used:${token}`);

  if (used)
    return res.status(409).json({ error: "Token replay detected" });

  await redisClient.setEx(`used:${token}`, 90, "1");

  await redisClient.del(`failed:${userId}`);

  await logEvent(userId, "VERIFICATION_SUCCESS", req.ip);

  res.json({ status: "success" });
});

app.post("/api/mfa/recover", async (req, res) => {
  const { userId, recoveryCode } = req.body;

  const hash = crypto
    .createHash("sha256")
    .update(recoveryCode)
    .digest("hex");

  const result = await pool.query(
    "SELECT id FROM recovery_codes WHERE user_id=$1 AND code_hash=$2",
    [userId, hash]
  );

  if (result.rows.length === 0)
    return res.status(401).json({ error: "Invalid recovery code" });

  await pool.query(
    "DELETE FROM recovery_codes WHERE id=$1",
    [result.rows[0].id]
  );

  await logEvent(userId, "RECOVERY_CODE_USED", req.ip);

  const codes = await pool.query(
  "SELECT code_hash FROM recovery_codes WHERE user_id=$1",
  [userId]
);

res.json({
  status: "success",
  message: "MFA Enabled",
  recoveryCodes: codes.rows.map(r => r.code_hash)
});
});

app.get("/api/users/:id/audit-log", async (req, res) => {
  const userId = req.params.id;

  const logs = await pool.query(
    "SELECT id,user_id,event_type,ip_address,created_at FROM audit_log WHERE user_id=$1 ORDER BY created_at DESC",
    [userId]
  );

  res.json(logs.rows);
});

app.post("/api/mfa/users/:id/unlock", async (req, res) => {
  const userId = req.params.id;

  await pool.query(
    "UPDATE users SET is_locked=false WHERE id=$1",
    [userId]
  );

  await redisClient.del(`failed:${userId}`);

  res.json({ status: "account unlocked" });
});

const PORT = 3000;

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
