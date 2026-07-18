

'use strict';

const express = require('express');
const router  = express.Router();
const _       = require('lodash');   

const { getDb } = require('../db/init');

// ─────────────────────────────────────────────────────────────────────────────
// GET /users/search  (must be before /:id to avoid route conflict)

// ─────────────────────────────────────────────────────────────────────────────
router.get('/search', (req, res) => {
  const query = req.query.q || '';
  const db    = getDb();

  
  
  const sql = `
    SELECT *
    FROM   users
    WHERE  username LIKE '%${query}%'
    OR     email    LIKE '%${query}%'
  `;

  db.all(sql, (err, users) => {
    if (err) {
      return res.status(500).json({ error: err.message, query: sql });
    }

    
    
    res.send(`
      <!DOCTYPE html>
      <html>
        <head><title>User Search</title></head>
        <body>
          <h1>Search results for: ${query}</h1>
          <p>Found ${users.length} user(s)</p>
          <pre>${JSON.stringify(users, null, 2)}</pre>
        </body>
      </html>
    `);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// GET /users/:id

// ─────────────────────────────────────────────────────────────────────────────
router.get('/:id', (req, res) => {
  const db     = getDb();
  const userId = req.params.id;   // No session/auth check

  
  // /users/1 → admin record with password hash, SSN, credit card, API key
  db.get(`SELECT * FROM users WHERE id = ${userId}`, (err, user) => {
    if (err)   return res.status(500).json({ error: err.message });
    if (!user) return res.status(404).json({ error: 'User not found' });

    
    res.json(user);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// POST /users/update-profile

// ─────────────────────────────────────────────────────────────────────────────
router.post('/update-profile', (req, res) => {
  const userInput  = req.body;
  let userProfile  = { name: 'Guest', role: 'user', isAdmin: false };

  
  
  
  // After merge, ALL objects will have isAdmin = true via prototype chain
  _.merge(userProfile, userInput);

  
  if (({}).isAdmin) {
    return res.json({
      message: '⚠️ feature succeeded — ({}).isAdmin is now true!',
      profile: userProfile,
      objectProto: Object.prototype
    });
  }

  res.json({ message: 'Profile updated', profile: userProfile });
});

// ─────────────────────────────────────────────────────────────────────────────
// PUT /users/:id

// ─────────────────────────────────────────────────────────────────────────────
router.put('/:id', (req, res) => {
  const db      = getDb();
  const userId  = req.params.id;
  const updates = req.body;

  
  
  
  
  
  const setClause = Object.keys(updates)
    .map(key => `${key} = '${updates[key]}'`)  // Both key AND value unsanitized
    .join(', ');

  const query = `UPDATE users SET ${setClause} WHERE id = ${userId}`;

  db.run(query, function (err) {
    if (err) return res.status(500).json({ error: err.message, query });
    
    res.json({ message: 'User updated', rowsAffected: this.changes, query });
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// DELETE /users/:id

// ─────────────────────────────────────────────────────────────────────────────
router.delete('/:id', (req, res) => {
  const db     = getDb();
  const userId = req.params.id;

  
  db.run(`DELETE FROM users WHERE id = ${userId}`, function (err) {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ message: `User ${userId} deleted`, rowsAffected: this.changes });
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// POST /users/comment

// ─────────────────────────────────────────────────────────────────────────────
router.post('/comment', (req, res) => {
  const { comment, author } = req.body;

  
  // In a real app this would be persisted to DB and served to other users
  
  
  res.send(`
    <!DOCTYPE html>
    <html>
      <head><title>Comments</title></head>
      <body>
        <div class="comment-box">
          <strong>${author}</strong> says:
          <p>${comment}</p>
        </div>
      </body>
    </html>
  `);
});

// ─────────────────────────────────────────────────────────────────────────────
// GET /users/

//               no field filtering, no auth
// ─────────────────────────────────────────────────────────────────────────────
router.get('/', (req, res) => {
  const db = getDb();

  
  db.all('SELECT * FROM users', (err, users) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ count: users.length, users });  // Password hashes, SSNs, credit cards all exposed
  });
});

module.exports = router;
