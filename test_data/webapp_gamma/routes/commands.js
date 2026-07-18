

'use strict';

const express              = require('express');
const router               = express.Router();
const { exec, spawn, execSync } = require('child_process');

// ─────────────────────────────────────────────────────────────────────────────
// GET /cmd/exec

// ─────────────────────────────────────────────────────────────────────────────
router.get('/exec', (req, res) => {
  const cmd = req.query.cmd;

  if (!cmd) {
    return res.status(400).json({ error: 'cmd parameter required' });
  }

  
  // exec() runs the command in a shell, enabling: pipes, semicolons, backticks, $()
  exec(cmd, { timeout: 15000 }, (err, stdout, stderr) => {
    
    res.json({
      command:  cmd,          // Echoes the injected command
      stdout:   stdout || '',
      stderr:   stderr || '',
      error:    err ? err.message : null,
      exitCode: err ? err.code : 0,
      killed:   err ? err.killed : false
    });
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// GET /cmd/ping

// ─────────────────────────────────────────────────────────────────────────────
router.get('/ping', (req, res) => {
  const host = req.query.host;

  if (!host) {
    return res.status(400).json({ error: 'host parameter required' });
  }

  
  // Attacker controls everything after the IP address
  
  
  const command = `ping -c 4 ${host}`;

  exec(command, { timeout: 15000 }, (err, stdout, stderr) => {
    res.json({
      host,
      command,    // [DISC-1] Returns the injected command string
      output:     stdout,
      error:      stderr,
      exitCode:   err ? err.code : 0
    });
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// GET /cmd/nslookup

// ─────────────────────────────────────────────────────────────────────────────
router.get('/nslookup', (req, res) => {
  const domain = req.query.domain;

  if (!domain) {
    return res.status(400).json({ error: 'domain parameter required' });
  }

  try {
    
    //   - Blocks entire event loop until command finishes (DoS risk)
    //   - Shell interpolation still possible: domain=google.com;id
    const output = execSync(`nslookup ${domain}`, { timeout: 5000 }).toString();

    res.json({ domain, output });
  } catch (err) {
    
    res.status(500).json({
      error:  err.message,
      stderr: err.stderr?.toString(),
      stdout: err.stdout?.toString(),
      status: err.status
    });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// GET /cmd/traceroute

// ─────────────────────────────────────────────────────────────────────────────
router.get('/traceroute', (req, res) => {
  const host = req.query.host;

  if (!host) {
    return res.status(400).json({ error: 'host parameter required' });
  }

  
  
  // Note: shell:true makes spawn() behave exactly like exec()
  const proc = spawn('traceroute', [host], { shell: true, timeout: 15000 });

  let stdout = '';
  let stderr = '';

  proc.stdout.on('data', (data) => { stdout += data.toString(); });
  proc.stderr.on('data', (data) => { stderr += data.toString(); });

  proc.on('close', (code) => {
    res.json({ host, stdout, stderr, exitCode: code });
  });

  proc.on('error', (err) => {
    res.status(500).json({ error: err.message });
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// POST /cmd/template

// ─────────────────────────────────────────────────────────────────────────────
router.post('/template', (req, res) => {
  const { template, value } = req.body;

  
  // The template itself can contain shell commands:
  //   template = "echo result: {value} && cat /etc/passwd"
  //   value    = "$(id)"  or  "`id`"
  const command = (template || '').replace('{value}', value || '');

  exec(command, { timeout: 10000 }, (err, stdout, stderr) => {
    res.json({
      template,
      value,
      command,    // [DISC-1] Full injected command returned
      stdout,
      stderr,
      error: err ? err.message : null
    });
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// GET /cmd/whois

// ─────────────────────────────────────────────────────────────────────────────
router.get('/whois', (req, res) => {
  const domain = req.query.domain;

  
  exec(`whois ${domain}`, { timeout: 10000 }, (err, stdout, stderr) => {
    res.json({ domain, stdout, stderr, error: err?.message });
  });
});

module.exports = router;
