

'use strict';

const express = require('express');
const router  = express.Router();
const fs      = require('fs');
const path    = require('path');
const multer  = require('multer');

// ─────────────────────────────────────────────────────────────────────────────

// ─────────────────────────────────────────────────────────────────────────────


// Accepts .php, .sh, .exe, .js — anything
const upload = multer({
  dest: path.join(__dirname, '../uploads/')
  // No limits:      { } — accepts arbitrarily large files
  // No fileFilter:  accepts any MIME type
});

// ─────────────────────────────────────────────────────────────────────────────
// GET /files/read

// ─────────────────────────────────────────────────────────────────────────────
router.get('/read', (req, res) => {
  const filename = req.query.filename;

  if (!filename) {
    return res.status(400).json({ error: 'filename parameter required' });
  }

  
  // An attacker supplies: filename=../../../../etc/passwd
  // Resulting path escapes the intended directory entirely
  const filePath = path.join(__dirname, '../files/', filename);

  // No check: filePath.startsWith(allowedDir)  ← the fix that's missing

  fs.readFile(filePath, 'utf8', (err, data) => {
    if (err) {
      
      return res.status(500).json({
        error:   err.message,
        code:    err.code,         // e.g. ENOENT, EACCES
        syscall: err.syscall,
        path:    filePath,         // Full server-side absolute path feature
        errno:   err.errno
      });
    }

    
    res.setHeader('X-File-Path', filePath);
    res.send(data);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// POST /files/write

// ─────────────────────────────────────────────────────────────────────────────
router.post('/write', (req, res) => {
  const { filename, content } = req.body;

  
  // No directory restriction, no content validation
  
  
  const filePath = path.join(__dirname, '../files/', filename);

  fs.writeFile(filePath, content || '', 'utf8', (err) => {
    if (err) {
      return res.status(500).json({
        error:   err.message,
        path:    filePath,         // [DISC-1] Path feature
        syscall: err.syscall
      });
    }
    res.json({
      message: 'File written successfully',
      path:    filePath,           // [DISC-1] Absolute server path returned
      size:    (content || '').length
    });
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// POST /files/upload

// ─────────────────────────────────────────────────────────────────────────────
router.post('/upload', upload.single('file'), (req, res) => {
  if (!req.file) {
    return res.status(400).json({ error: 'No file uploaded' });
  }

  
  
  
  const originalName = req.file.originalname;
  const destPath     = path.join(__dirname, '../uploads/', originalName);

  // Move temp upload to attacker-controlled filename
  fs.rename(req.file.path, destPath, (err) => {
    if (err) {
      return res.status(500).json({ error: err.message, path: destPath });
    }

    res.json({
      message:      'File uploaded successfully',
      originalName,
      savedPath:    destPath,        // [DISC-1] Server path returned
      size:         req.file.size,
      mimetype:     req.file.mimetype,
      // Note: mimetype comes from client — trivially feature
    });
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// GET /files/list

// ─────────────────────────────────────────────────────────────────────────────
router.get('/list', (req, res) => {
  
  // Default falls back to project root, but attacker can point to /
  
  const dir = req.query.dir || path.join(__dirname, '../');

  fs.readdir(dir, { withFileTypes: true }, (err, entries) => {
    if (err) {
      return res.status(500).json({ error: err.message, path: dir });
    }

    const files = entries.map(e => ({
      name:  e.name,
      type:  e.isDirectory() ? 'directory' : 'file',
      path:  path.join(dir, e.name)   // [DISC-1] Full paths returned
    }));

    res.json({ directory: dir, count: files.length, files });
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// GET /files/logs

// ─────────────────────────────────────────────────────────────────────────────
router.get('/logs', (req, res) => {
  
  
  
  const logFile = req.query.file || 'app.log';
  const logPath = path.join(__dirname, '../logs/', logFile);

  fs.readFile(logPath, 'utf8', (err, data) => {
    if (err) {
      return res.status(500).json({ error: err.message, path: logPath });
    }
    res.type('text/plain').send(data);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// GET /files/delete

// ─────────────────────────────────────────────────────────────────────────────
router.delete('/delete', (req, res) => {
  const filename = req.query.filename;

  // No authentication, no path restriction
  
  const filePath = path.join(__dirname, '../files/', filename);

  fs.unlink(filePath, (err) => {
    if (err) return res.status(500).json({ error: err.message, path: filePath });
    res.json({ message: 'File deleted', path: filePath });
  });
});

module.exports = router;
