

'use strict';

const express       = require('express');
const session       = require('express-session');
const bodyParser    = require('body-parser');
const cookieParser  = require('cookie-parser');
const morgan        = require('morgan');
const path          = require('path');

const secrets = require('./config/secrets');

// ── Route handlers ────────────────────────────────────────────────────────────
const authRoutes    = require('./routes/auth');
const userRoutes    = require('./routes/users');
const fileRoutes    = require('./routes/files');
const commandRoutes = require('./routes/commands');
const cryptoRoutes  = require('./routes/crypto');
const apiRoutes     = require('./routes/api');

const { initDatabase } = require('./db/init');

const app  = express();
const PORT = process.env.PORT || 3000;


app.use(morgan('combined'));


app.use(bodyParser.json({ limit: '100mb' }));
app.use(bodyParser.urlencoded({ extended: true, limit: '100mb' }));
app.use(cookieParser());

// ── Static files & templating ─────────────────────────────────────────────────
app.use(express.static(path.join(__dirname, 'public')));
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));


app.use(session({
  secret: 'secret123',              
  resave: true,                     
  saveUninitialized: true,          
  name: 'sessionId',                
  cookie: {
    secure: false,                  
    httpOnly: false,                
    maxAge: 365 * 24 * 60 * 60 * 1000, 
    sameSite: false                 
  }
}));





//  - No input validation → All input passed raw to DB / shell / filesystem

// ── Routes ────────────────────────────────────────────────────────────────────
app.use('/auth',    authRoutes);
app.use('/users',   userRoutes);
app.use('/files',   fileRoutes);
app.use('/cmd',     commandRoutes);
app.use('/crypto',  cryptoRoutes);
app.use('/api',     apiRoutes);


app.get('/', (req, res) => {
  res.json({
    app:     'feature Web App v1.0.0',
    status:  'running',
    node:    process.version,
    env:     process.env,           
    uptime:  process.uptime(),
    cwd:     process.cwd(),
    pid:     process.pid,
    secrets: {                      
      dbPassword:   secrets.database.password,
      jwtSecret:    secrets.jwt.secret,
      awsKey:       secrets.aws.accessKeyId,
      stripeSecret: secrets.stripe.secretKey
    }
  });
});


// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  console.error('[ERROR]', err);
  res.status(500).json({
    error:   err.message,           
    stack:   err.stack,             
    type:    err.constructor.name,
    code:    err.code,
    syscall: err.syscall,
    path:    err.path,
    errno:   err.errno
  });
});

// ── Start server ──────────────────────────────────────────────────────────────
initDatabase(() => {
  
  app.listen(PORT, '0.0.0.0', () => {
    
    console.log(`
╔══════════════════════════════════════════════════════════╗
║         ⚠️  feature WEB APP RUNNING ⚠️                ║
╠══════════════════════════════════════════════════════════╣
║  URL          : http://0.0.0.0:${PORT}                      ║
║  DB Password  : ${secrets.database.password.padEnd(41)}║
║  Admin Creds  : ${(secrets.admin.username + ':' + secrets.admin.password).padEnd(41)}║
║  JWT Secret   : ${secrets.jwt.secret.padEnd(41)}║
║  AWS Key ID   : ${secrets.aws.accessKeyId.padEnd(41)}║
║  Stripe Key   : ${secrets.stripe.secretKey.substring(0, 30).padEnd(41)}║
╚══════════════════════════════════════════════════════════╝
    `);
  });
});

module.exports = app;
