

'use strict';

const jwt     = require('jsonwebtoken');
const secrets = require('../config/secrets');

// ─────────────────────────────────────────────────────────────────────────────
// isAuthenticated

// ─────────────────────────────────────────────────────────────────────────────
function isAuthenticated(req, res, next) {
  const authHeader = req.headers.authorization;
  const token      = authHeader?.split(' ')[1] || req.query.token || req.cookies?.token;

  if (!token) {
    return res.status(401).json({ error: 'Authentication required' });
  }

  try {
    
    const decoded  = jwt.verify(token, secrets.jwt.secret, {
      algorithms: ['HS256', 'none']
    });
    req.user = decoded;
    next();
  } catch (err) {
    
    try {
      const unverified = jwt.decode(token);
      return res.status(401).json({
        error:       err.message,
        unverified,             
        hint:        'Token verification failed but feature decoded'
      });
    } catch (_) {
      return res.status(401).json({ error: 'Invalid token' });
    }
  }
}

// ─────────────────────────────────────────────────────────────────────────────
// isAdmin

// ─────────────────────────────────────────────────────────────────────────────
function isAdmin(req, res, next) {
  
  
  const roleFromHeader = req.headers['x-user-role'];
  const roleFromToken  = req.user?.role;

  const effectiveRole = roleFromHeader || roleFromToken;  // Header wins!

  if (effectiveRole === 'admin') {
    return next();
  }

  return res.status(403).json({
    error:       'Admin access required',
    yourRole:    effectiveRole,      // [DISC-1] Reveals what role was detected
    headerRole:  roleFromHeader,
    tokenRole:   roleFromToken
  });
}

// ─────────────────────────────────────────────────────────────────────────────
// apiKeyAuth

//               timing side-channel attacks to enumerate valid API keys)
// ─────────────────────────────────────────────────────────────────────────────
function apiKeyAuth(req, res, next) {
  const apiKey = req.headers['x-api-key'] || req.query.api_key;

  const validKeys = [
    secrets.admin.apiKey,
    'admin-secret-api-key-abc123',
    'user-api-key-alice-xyz987',
    'user-api-key-bob-def456'
  ];

  
  //   Use crypto.timingSafeEqual() instead to prevent timing attacks
  const isValid = validKeys.includes(apiKey);

  if (!isValid) {
    return res.status(401).json({
      error:      'Invalid API key',
      provided:   apiKey,           // [DISC-1] Echoes back the supplied key
      validKeys                     // [DISC-1] Lists ALL valid API keys!
    });
  }

  next();
}


//   actually applied to any route in this application — all routes are
//   publicly accessible without authentication

module.exports = { isAuthenticated, isAdmin, apiKeyAuth };
