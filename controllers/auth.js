const express = require('express');
const router = express.Router();
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const ddb = require('../config/dynamodb');
const { GetCommand, PutCommand, UpdateCommand } = require('@aws-sdk/lib-dynamodb');

const TableName = process.env.DYNAMODB_TABLE_NAME;

// Login
router.post('/', async (req, res) => {
    try {
        let user = await ddb.send(new GetCommand({
            TableName,
            Key: {
                username: `USER#${req.body.username.toLowerCase()}`,
                sort_key: 'PROFILE',
            },
        }));

        if (!user.Item || !user.Item.email_verified) {
            return res.status(404).json({ message: 'Could not find a verified user with those credentials' });
        }

        const passwordMatch = await bcrypt.compare(req.body.password, user.Item.password_digest);
        if (!passwordMatch) {
            return res.status(404).json({ message: 'Could not find a user with the provided username and password' });
        }

        const secureSession = await bcrypt.hash(String(new Date() + req.body.username.toLowerCase()), 10);
        const token = jwt.sign(
            { username: req.body.username.toLowerCase(), roles: user.Item.roles, session: secureSession },
            process.env.JWT_SECRET,
            { expiresIn: '30m' }
        );
        const refreshToken = jwt.sign(
            { userId: req.body.username.toLowerCase(), roles: user.Item.roles, session: secureSession },
            process.env.JWT_REFRESH_SECRET,
            { expiresIn: '12h' }
        );

        // Store all sessions in a single SESSION record per user.
        // Read existing sessions, add new one, then write back.
        const existingRecord = await ddb.send(new GetCommand({
            TableName,
            Key: {
                username: `USER#${req.body.username.toLowerCase()}`,
                sort_key: 'SESSION',
            },
        }));

        const currentSessions = existingRecord.Item?.sessions || {};
        currentSessions[secureSession] = {
            valid: true,
            createdAt: new Date().toISOString(),
        };

        await ddb.send(new PutCommand({
            TableName,
            Item: {
                username: `USER#${req.body.username.toLowerCase()}`,
                sort_key: 'SESSION',
                sessions: currentSessions,
            },
        }));

        req.session.refreshToken = refreshToken;

        if (req.headers.platform === 'mobile') {
            res.json({ user: req.body.username.toLowerCase(), token, refreshToken, secureSession, roles: user.Item.roles });
        } else {
            res.json({ user: req.body.username.toLowerCase(), token, secureSession, roles: user.Item.roles });
        }
    } catch (err) {
        console.error('Login error:', err);
        res.status(500).json({ message: 'Something went wrong, please try again' });
    }
});

// Logout
router.post('/logout', async (req, res) => {
    const token = req.headers.authorization?.split(' ')[1];
    if (!token) return res.status(401).json({ error: 'Missing token' });

    try {
        const payload = jwt.verify(token, process.env.JWT_SECRET);

        await ddb.send(new UpdateCommand({
            TableName,
            Key: {
                username: `USER#${payload.username.toLowerCase()}`,
                sort_key: 'SESSION',
            },
            UpdateExpression: 'SET #s.#key.#v = :false',
            ExpressionAttributeNames: {
                '#s': 'sessions',
                '#key': payload.session,
                '#v': 'valid',
            },
            ExpressionAttributeValues: { ':false': false },
        }));
    } catch (err) {
        if (err.name !== 'TokenExpiredError') {
            console.error('Logout error:', err);
        }
        // Expired tokens are fine — session is already dead
    }

    res.status(200).json(null);
});

module.exports = router;
