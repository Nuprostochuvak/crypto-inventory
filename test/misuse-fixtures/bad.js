const https = require('https');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const agent = new https.Agent({ rejectUnauthorized: false });
const c = crypto.createCipheriv('aes-128-ecb', key, null);
const g = crypto.createCipheriv('aes-256-gcm', key, Buffer.alloc(12));
const dk = crypto.pbkdf2Sync(password, salt, 1000, 32, 'sha256');
const h = crypto.createHash('md5').update(password).digest('hex');
const token = Math.random().toString(36).slice(2);
const claims = jwt.verify(
  req.headers.authorization,
  publicKey
);
const t = jwt.sign({ sub: 1 }, 'super-secret');
