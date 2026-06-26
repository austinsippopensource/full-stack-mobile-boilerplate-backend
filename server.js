require('dotenv').config();
const express = require('express');
const bodyParser = require('body-parser');
const cors = require('cors');
const cookieSession = require('cookie-session');
const requireAuth = require('./middleware/requireAuth');

const app = express();

app.use(cors({
    origin: process.env.WEB_ORIGIN || 'http://localhost:3000',
    credentials: true,
}));

app.use(cookieSession({
    name: 'session',
    sameSite: 'strict',
    httpOnly: true,
    keys: [process.env.SESSION_SECRET],
    maxAge: 3 * 60 * 60 * 1000,
}));

app.use(express.static('public'));
app.use(express.urlencoded({ extended: true }));
app.use(bodyParser.json());

// Public routes — no auth required
app.use('/api', require('./controllers/auth'));           // POST /api (login), POST /api/logout
app.use('/api/signup', require('./controllers/signup'));  // POST /api/signup, GET /api/signup/confirm
app.use('/api/resetpassword', require('./controllers/passwordReset')); // POST /api/resetpassword, POST /api/resetpassword/reset
app.use('/api/refresh-token', require('./controllers/refreshToken'));   // POST /api/refresh-token

// Auth middleware — all routes below require a valid JWT
app.use(requireAuth);

// Protected routes
app.use('/api/refreshProfile', require('./controllers/refreshProfile'));   // GET  /api/refreshProfile
app.use('/api/changepassword', require('./controllers/changePassword'));   // POST /api/changepassword
app.use('/api/account', require('./controllers/deleteAccount'));           // DELETE /api/account

// Add your app-specific protected routes here (requireRole available for access control):
// const requireRole = require('./middleware/requireRole');
// app.use('/api/admin', requireRole('Admin'), require('./controllers/admin'));
// app.use('/api/yourresource', require('./controllers/yourresource'));

app.get('/', (req, res) => res.send('server is working'));

app.listen(process.env.PORT, '0.0.0.0', () => {
    console.log(`Listening on port ${process.env.PORT}`);
});
