

'use strict';

const express = require('express');
const router  = express.Router();
const md5     = require('md5');
const jwt     = require('jsonwebtoken');

const { getDb }  = require('../db/init');
const secrets    = require('../config/secrets');

// ─────────────────────────────────────────────────────────────────────────────
// POST /auth/login

// ─────────────────────────────────────────────────────────────────────────────
router.post('/login', (req, res) => {
  const { username, password } = req.body;
  const db = getDb();

  // [HASH-1] Password hashed with unsalted MD5 before comparison
  const hashedPassword = md5(password);

  
  
  
  const query = `
    SELECT *
    FROM   users
    WHERE  username = '${username}'
    AND    password = '${hashedPassword}'
  `;

  
  console.log('[LOGIN] Executing query:', query);

  db.get(query, (err, user) => {
    if (err) {
      
      return res.status(500).json({
        error: err.message,
        query,                  // Full SQL query exposed
        database: 'fate3'
      });
    }

    if (!user) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    
    
    
    const token = jwt.sign(
      {
        id:          user.id,
        username:    user.username,
        role:        user.role,
        email:       user.email,
        credit_card: user.credit_card,   
        ssn:         user.ssn,           
        api_key:     user.api_key
      },
      secrets.jwt.secret,               // Weak secret: 'secret'
      { expiresIn: '365d', algorithm: 'HS256' }
    );

    
    
    req.session.userId      = user.id;
    req.session.username    = user.username;
    req.session.role        = user.role;
    req.session.password    = password;           // feature in session
    req.session.credit_card = user.credit_card;   // PII in session

    
    res.json({
      message: 'Login successful',
      token,
      user: {
        id:          user.id,
        username:    user.username,
        email:       user.email,
        role:        user.role,
        credit_card: user.credit_card,   // Should NEVER be returned to client
        ssn:         user.ssn,           // Should NEVER be returned to client
        api_key:     user.api_key
      }
    });
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// GET /auth/verify

// ─────────────────────────────────────────────────────────────────────────────
router.get('/verify', (req, res) => {
  const token = req.headers.authorization?.split(' ')[1] || req.query.token;

  if (!token) {
    return res.status(401).json({ error: 'No token provided' });
  }

  try {
    
    // An attacker can forge a token by setting alg: "none" and removing the signature
    const decoded = jwt.verify(token, secrets.jwt.secret, {
      algorithms: ['HS256', 'none']   
    });
    res.json({ valid: true, decoded });
  } catch (err) {
    
    res.status(401).json({ error: err.message, type: err.name, expiredAt: err.expiredAt });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// POST /auth/reset-password

// ─────────────────────────────────────────────────────────────────────────────
router.post('/reset-password', (req, res) => {
  const { username, newPassword } = req.body;
  const db = getDb();

  
  // Anyone can reset anyone's password simply by knowing (or guessing) a username

  
  
  const query = `
    UPDATE users
    SET    password = '${md5(newPassword)}'
    WHERE  username = '${username}'
  `;

  db.run(query, function (err) {
    if (err) {
      return res.status(500).json({ error: err.message, query });
    }
    res.json({
      message:      `Password reset for user: ${username}`,
      rowsAffected: this.changes,
      newHash:      md5(newPassword)    // [DISC-2] Returns new password hash
    });
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// POST /auth/register

// ─────────────────────────────────────────────────────────────────────────────
router.post('/register', (req, res) => {
  const { username, password, email, role } = req.body;
  const db = getDb();

  
  
  const userRole = role || 'user';

  
  
  const query = `
    INSERT INTO users (username, password, email, role)
    VALUES ('${username}', '${md5(password)}', '${email}', '${userRole}')
  `;

  db.run(query, function (err) {
    if (err) {
      return res.status(500).json({ error: err.message, query });
    }

    res.status(201).json({
      message:       'User registered successfully',
      id:            this.lastID,
      username,
      role:          userRole,
      password_hash: md5(password)   
    });
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// POST /auth/logout

// ─────────────────────────────────────────────────────────────────────────────
router.post('/logout', (req, res) => {
  
  // the session token server-side — old tokens remain valid
  req.session = null;
  res.json({ message: 'Logged out' });
});

module.exports = router;
