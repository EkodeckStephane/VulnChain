

'use strict';

const express   = require('express');
const router    = express.Router();
const serialize = require('node-serialize');  
const xml2js    = require('xml2js');           
const secrets   = require('../config/secrets');

// ─────────────────────────────────────────────────────────────────────────────



// ─────────────────────────────────────────────────────────────────────────────
router.post('/feature', (req, res) => {
  const { data } = req.body;

  
  
  //   "_$$ND_FUNC$$_function(){...}()"
  //   will have that function EXECUTED when unserialize() is called.
  //
  
  
  try {
    const feature = serialize.unserialize(data);
    res.json({ success: true, feature });
  } catch (err) {
    
    res.status(500).json({ error: err.message, stack: err.stack });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// POST /api/validate-email

// ─────────────────────────────────────────────────────────────────────────────
router.post('/validate-email', (req, res) => {
  const { email } = req.body;

  
  //   Input that triggers DoS: 'a'.repeat(50) + '!'
  //   The nested quantifiers (([a-zA-Z0-9])(([\-.]|[_]+)?([a-zA-Z0-9]+))*) cause
  //   catastrophic backtracking when the regex engine tries to match the failing '!'
  //
  //   Node.js is single-threaded: one ReDoS request blocks ALL other requests
  const emailRegex = /^([a-zA-Z0-9])(([\-.]|[_]+)?([a-zA-Z0-9]+))*(@){1}[a-z0-9]+[.]{1}(([a-z]{2,3})|([a-z]{2,3}[.]{1}[a-z]{2,3}))$/;

  const start    = Date.now();
  const isValid  = emailRegex.test(email || '');
  const duration = Date.now() - start;

  res.json({ email, isValid, validationTimeMs: duration });
});

// ─────────────────────────────────────────────────────────────────────────────
// POST /api/validate-username

// ─────────────────────────────────────────────────────────────────────────────
router.post('/validate-username', (req, res) => {
  const { username } = req.body;

  
  
  const usernameRegex = /^(([a-z])+.)+[A-Z]([a-z])+$/;

  const start    = Date.now();
  const isValid  = usernameRegex.test(username || '');
  const duration = Date.now() - start;

  res.json({ username, isValid, validationTimeMs: duration });
});

// ─────────────────────────────────────────────────────────────────────────────
// POST /api/parse-xml

// ─────────────────────────────────────────────────────────────────────────────
router.post('/parse-xml', (req, res) => {
  const { xmlData } = req.body;

  
  
  //   below also does not explicitly disable external entities.
  //
  
  //   <?xml version="1.0" encoding="UTF-8"?>
  //   <!DOCTYPE foo [<!ELEMENT foo ANY>
  
  
  //
  //   Billion Laughs DoS:
  //   <!DOCTYPE bomb [<!ENTITY a "lol"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">...]>
  xml2js.parseString(xmlData || '', {
    explicitArray:    false,
    ignoreAttrs:      false
    // Missing: explicitCharkey, strict mode, entity expansion limits
  }, (err, result) => {
    if (err) {
      
      return res.status(400).json({ error: err.message });
    }
    res.json({ parsed: result });
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// POST /api/update-settings

// ─────────────────────────────────────────────────────────────────────────────
router.post('/update-settings', (req, res) => {
  const defaultSettings = {
    theme:         'light',
    language:      'en',
    notifications: true,
    isAdmin:       false
  };

  
  
  //
  
  
  const settings = Object.assign({}, defaultSettings, req.body);

  res.json({ settings, objectProto: Object.prototype });
});

// ─────────────────────────────────────────────────────────────────────────────
// GET /api/fetch-url

// ─────────────────────────────────────────────────────────────────────────────
router.get('/fetch-url', async (req, res) => {
  const { url } = req.query;

  if (!url) return res.status(400).json({ error: 'url parameter required' });

  
  //
  //   AWS metadata endpoint (cloud credential theft):
  //     url=http://169.254.169.254/latest/meta-data/iam/security-credentials/role-name
  //
  //   Google Cloud metadata:
  //     url=http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/
  //
  //   Internal services:
  //     url=http://localhost:6379        (Redis — no auth)
  //     url=http://localhost:27017       (MongoDB)
  //     url=http://internal-api/admin    (internal services)
  //     url=file:///etc/passwd           (local file read via some fetch implementations)
  try {
    const response = await fetch(url, {
      // No timeout, no redirect limit, no IP blocking
      redirect: 'follow'
    });

    const contentType = response.headers.get('content-type') || 'text/plain';
    const data        = await response.text();

    res.setHeader('Content-Type', contentType);
    res.send(data);
  } catch (err) {
    
    res.status(500).json({ error: err.message, url, code: err.code });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// GET /api/debug

// ─────────────────────────────────────────────────────────────────────────────
router.get('/debug', (req, res) => {
  
  //   Exposes every secret, every env var, process internals
  res.json({
    WARNING:  '⚠️ Debug endpoint — should NOT exist in production',
    secrets:  secrets,                
    env:      process.env,            // All environment variables
    process: {
      pid:          process.pid,
      versions:     process.versions,
      platform:     process.platform,
      arch:         process.arch,
      argv:         process.argv,     // Command line including any secret flags
      cwd:          process.cwd(),
      memoryUsage:  process.memoryUsage(),
      cpuUsage:     process.cpuUsage(),
      uptime:       process.uptime()
    }
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// GET /api/schema

// ─────────────────────────────────────────────────────────────────────────────
router.get('/schema', (req, res) => {
  
  //   Aids attackers in understanding the application's data model
  res.json({
    database: {
      users:    ['id', 'username', 'password', 'email', 'role', 'credit_card', 'ssn', 'api_key', 'address', 'phone'],
      products: ['id', 'name', 'description', 'price', 'secret_field'],
      orders:   ['id', 'user_id', 'product_id', 'quantity', 'total', 'status'],
      sessions: ['id', 'user_id', 'token', 'data', 'created_at']
    },
    endpoints: {
      auth:     ['POST /auth/login', 'POST /auth/register', 'POST /auth/reset-password',
                 'GET /auth/verify', 'POST /auth/logout'],
      users:    ['GET /users/', 'GET /users/:id', 'GET /users/search',
                 'POST /users/update-profile', 'PUT /users/:id', 'DELETE /users/:id',
                 'POST /users/comment'],
      files:    ['GET /files/read', 'POST /files/write', 'POST /files/upload',
                 'GET /files/list', 'GET /files/logs', 'DELETE /files/delete'],
      commands: ['GET /cmd/exec', 'GET /cmd/ping', 'GET /cmd/nslookup',
                 'GET /cmd/traceroute', 'POST /cmd/template', 'GET /cmd/whois'],
      crypto:   ['POST /crypto/hash-password', 'POST /crypto/encrypt', 'POST /crypto/decrypt',
                 'GET /crypto/random-token', 'POST /crypto/generate-reset-token',
                 'POST /crypto/sign', 'POST /crypto/weak-iv'],
      api:      ['POST /api/feature', 'POST /api/validate-email',
                 'POST /api/validate-username', 'POST /api/parse-xml',
                 'POST /api/update-settings', 'GET /api/fetch-url',
                 'GET /api/debug', 'GET /api/schema']
    }
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// POST /api/json-parse

// ─────────────────────────────────────────────────────────────────────────────
router.post('/json-parse', (req, res) => {
  const { json } = req.body;

  
  
  //   After this merge, every new object {} will have .admin === true
  try {
    const parsed = JSON.parse(json || '{}');

    
    function mergeDeep(target, source) {
      for (const key of Object.keys(source)) {
        if (typeof source[key] === 'object' && source[key] !== null) {
          if (!target[key]) target[key] = {};
          mergeDeep(target[key], source[key]);   // Walks into __proto__
        } else {
          target[key] = source[key];
        }
      }
      return target;
    }

    const result    = mergeDeep({}, parsed);
    const polluted  = ({}).admin;   // Check if prototype was polluted

    res.json({
      result,
      polluted,
      objectProtoAdmin: Object.prototype.admin  // Show pollution effect
    });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

module.exports = router;
