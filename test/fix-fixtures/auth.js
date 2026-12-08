const jwt = require('jsonwebtoken');
const KEY = `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEexampleexampleexampleexampleexampleexampleexampleexampleexampleexampleexampleAAAA==
-----END PUBLIC KEY-----`;
function check(token) {
  return jwt.verify(token, KEY);
}
const t = jwt.sign({ a: 1 }, 'super-secret-value');
module.exports = { check, t };
