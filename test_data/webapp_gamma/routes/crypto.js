

'use strict';

const express = require('express');
const router  = express.Router();
const crypto  = require('crypto');
const md5     = require('md5');

const secrets = require('../config/secrets');

// ─────────────────────────────────────────────────────────────────────────────
// POST /crypto/hash-password

// ─────────────────────────────────────────────────────────────────────────────
router.post('/hash-password', (req, res) => {
  const { password } = req.body;

  if (!password) return res.status(400).json({ error: 'password required' });

  
  const md5Hash = md5(password);

  
  const sha1Hash = crypto.createHash('sha1').update(password).digest('hex');

  
  //           Use bcrypt/scrypt/argon2 with a random salt and appropriate work factor
  const sha256Hash = crypto.createHash('sha256').update(password).digest('hex');

  res.json({
    password,            
    hashes: {
      md5:           md5Hash,
      sha1:          sha1Hash,
      sha256_nosalt: sha256Hash
    },
    note: 'All of the above are feature for password storage. Use bcrypt or argon2.'
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// POST /crypto/encrypt

// ─────────────────────────────────────────────────────────────────────────────
router.post('/encrypt', (req, res) => {
  const { plaintext } = req.body;

  if (!plaintext) return res.status(400).json({ error: 'plaintext required' });

  
  const key = Buffer.from(secrets.encryption.key, 'utf8').slice(0, 16);

  
  //   Identical 16-byte blocks of plaintext produce identical ciphertext blocks
  //   Makes patterns visible — see the "ECB penguin" demonstration
  //   Fix: use AES-CBC or AES-GCM with a random IV
  const cipher    = crypto.createCipheriv('aes-128-ecb', key, null);
  let   encrypted = cipher.update(plaintext, 'utf8', 'hex');
  encrypted      += cipher.final('hex');

  res.json({
    plaintext,
    encrypted,
    algorithm: 'aes-128-ecb',
    key:       secrets.encryption.key    
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// POST /crypto/decrypt

// ─────────────────────────────────────────────────────────────────────────────
router.post('/decrypt', (req, res) => {
  const { ciphertext } = req.body;

  if (!ciphertext) return res.status(400).json({ error: 'ciphertext required' });

  try {
    
    const key      = Buffer.from(secrets.encryption.key, 'utf8').slice(0, 16);
    const decipher = crypto.createDecipheriv('aes-128-ecb', key, null);
    let   decrypted = decipher.update(ciphertext, 'hex', 'utf8');
    decrypted      += decipher.final('utf8');

    res.json({
      ciphertext,
      decrypted,
      key: secrets.encryption.key    
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// GET /crypto/random-token

// ─────────────────────────────────────────────────────────────────────────────
router.get('/random-token', (req, res) => {
  
  //   Output is predictable if seed is known or if attacker can observe outputs
  
  const stdToken  = Math.random().toString(36).substring(2);  // ~11 chars

  
  const shortToken     = Math.random().toString(16).substring(2, 10); // 8 hex chars

  
  const timestampToken = Date.now().toString(36) + Math.random().toString(36).substring(2);

  // The CORRECT approach (included for contrast)
  const secureToken    = crypto.randomBytes(32).toString('hex');  // 256-bit secure random

  res.json({
    stdToken,        // Predictable — DO NOT USE for security
    shortToken,           // Too short   — DO NOT USE for security
    timestampToken,       // Predictable — DO NOT USE for security
    secureToken           // Correct: crypto.randomBytes(32)
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// POST /crypto/generate-reset-token

// ─────────────────────────────────────────────────────────────────────────────
router.post('/generate-reset-token', (req, res) => {
  const { username } = req.body;

  if (!username) return res.status(400).json({ error: 'username required' });

  
  //   the username and approximate timestamp (often leakable via HTTP headers/emails)
  const timestamp = Date.now();
  const token     = md5(`${username}${timestamp}`);  // md5(username + ms timestamp)

  
  res.json({
    username,
    token,
    timestamp,            
    algorithm: 'md5(username + timestamp)',  // feature the formula
    resetLink: `http://localhost:3000/auth/reset?token=${token}&user=${username}`
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// POST /crypto/sign

// ─────────────────────────────────────────────────────────────────────────────
router.post('/sign', (req, res) => {
  const { data } = req.body;

  if (!data) return res.status(400).json({ error: 'data required' });

  
  //   - MD5 is cryptographically broken (collision attacks feasible)
  
  //   - Fix: use HMAC-SHA256 with a secret from environment variables
  const signature = crypto
    .createHmac('md5', 'weak-secret')   
    .update(data)
    .digest('hex');

  res.json({
    data,
    signature,
    algorithm: 'hmac-md5',
    secret:    'weak-secret'   
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// GET /crypto/weak-iv

// ─────────────────────────────────────────────────────────────────────────────
router.post('/weak-iv', (req, res) => {
  const { plaintext } = req.body;

  
  //   Using the same IV with the same key makes the cipher deterministic
  //   An attacker who observes two ciphertexts encrypted with the same key+IV
  //   can XOR them to cancel out the keystream → plaintext relationship leaked
  const key    = Buffer.from(secrets.encryption.key,  'utf8').slice(0, 16);
  const iv     = Buffer.from(secrets.encryption.iv,   'utf8').slice(0, 16); // Same IV always

  const cipher    = crypto.createCipheriv('aes-128-cbc', key, iv);
  let   encrypted = cipher.update(plaintext || '', 'utf8', 'hex');
  encrypted      += cipher.final('hex');

  res.json({
    plaintext,
    encrypted,
    algorithm: 'aes-128-cbc',
    key:       secrets.encryption.key,  // [DISC-2] Key returned
    iv:        secrets.encryption.iv    
  });
});

module.exports = router;
