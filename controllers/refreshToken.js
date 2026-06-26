const router = require('express').Router();
const jwt = require('jsonwebtoken');
const ddb = require('../config/dynamodb');
const { GetCommand } = require('@aws-sdk/lib-dynamodb');

const TableName = process.env.DYNAMODB_TABLE_NAME;

router.post('/', async (req, res) => {
    // Web sends refresh token via cookie session; mobile sends it in the request body
    const refreshToken = req.session.refreshToken ?? req.body.refreshToken;

    if (!refreshToken) {
        return res.status(401).json({ error: 'Missing refresh token' });
    }

    try {
        const payload = jwt.verify(refreshToken, process.env.JWT_REFRESH_SECRET);

        const sessionRecord = await ddb.send(new GetCommand({
            TableName,
            Key: {
                username: `USER#${payload.userId.toLowerCase()}`,
                sort_key: 'SESSION',
            },
        }));

        const session = sessionRecord.Item?.sessions?.[payload.session];
        if (!session || !session.valid) {
            throw new Error('Token invalidated');
        }

        const newAccessToken = jwt.sign(
            { username: payload.userId.toLowerCase(), roles: payload.roles, session: payload.session },
            process.env.JWT_SECRET,
            { expiresIn: '30m' }
        );

        return res.json({ accessToken: newAccessToken });
    } catch (err) {
        console.error('Refresh token error:', err.message);
        return res.status(401).json({ error: 'Invalid refresh token. Please log in again.' });
    }
});

module.exports = router;
