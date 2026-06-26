const router = require('express').Router();
const bcrypt = require('bcrypt');
const ddb = require('../config/dynamodb');
const { GetCommand, DeleteCommand } = require('@aws-sdk/lib-dynamodb');

const TableName = process.env.DYNAMODB_TABLE_NAME;

// Requires auth middleware. Asks for password confirmation before deleting.
router.delete('/', async (req, res) => {
    const { password } = req.body;
    if (!password) {
        return res.status(400).json({ error: 'Password is required to delete your account' });
    }

    try {
        const username = req.currentUser.username.toLowerCase();

        const user = await ddb.send(new GetCommand({
            TableName,
            Key: { username: `USER#${username}`, sort_key: 'PROFILE' },
        }));

        if (!user.Item || !await bcrypt.compare(password, user.Item.password_digest)) {
            return res.status(400).json({ error: 'Incorrect password' });
        }

        // Delete all core user records in parallel.
        // ADD any app-specific records here (e.g. posts, settings, uploads).
        await Promise.all([
            ddb.send(new DeleteCommand({ TableName, Key: { username: `USER#${username}`, sort_key: 'PROFILE' } })),
            ddb.send(new DeleteCommand({ TableName, Key: { username: `USER#${username}`, sort_key: 'SESSION' } })),
            ddb.send(new DeleteCommand({ TableName, Key: { username: `USER#${username}`, sort_key: 'PASSWORD_RESET' } })),
        ]);

        res.status(200).json({ message: 'Account deleted' });
    } catch (err) {
        console.error('Delete account error:', err);
        res.status(500).json({ error: 'Something went wrong, please try again' });
    }
});

module.exports = router;
