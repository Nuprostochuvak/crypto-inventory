const crypto = require('crypto');
const jwt = require('jsonwebtoken');
// rejectUnauthorized: false would be bad, but this is a comment
const agent = new https.Agent({ rejectUnauthorized: true });
const g = crypto.createCipheriv('aes-256-gcm', key, crypto.randomBytes(12));
const dk = crypto.pbkdf2Sync(password, salt, 600000, 32, 'sha256');
const claims = jwt.verify(token, publicKey, { algorithms: ['ES256'] });
const t = jwt.sign({ sub: 1 }, process.env.JWT_SECRET);
const x = Math.random() * 10;
const legacyAgent = new https.Agent({ rejectUnauthorized: false }); // crypto-inventory: ignore[tls-verify-disabled] internal test harness only
