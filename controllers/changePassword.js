const router = require('express').Router();
const bcrypt = require('bcrypt');
const ddb = require('../config/dynamodb');
const { GetCommand, UpdateCommand } = require('@aws-sdk/lib-dynamodb');
const { validatePassword } = require('../utils/passwordValidation');

const TableName = process.env.DYNAMODB_TABLE_NAME;

// Requires auth middleware to run first (req.currentUser must be set)
router.post('/', async (req, res) => {
    const { current, new: newPassword, confirm } = req.body;

    if (!current || !newPassword || !confirm) {
        return res.status(400).json({ error: 'All fields are required' });
    }

    const pwError = validatePassword(newPassword);
    if (pwError) return res.status(400).json({ error: pwError });

    if (newPassword !== confirm) {
        return res.status(400).json({ error: 'New passwords must match' });
    }

    try {
        let user = await ddb.send(new GetCommand({
            TableName,
            Key: {
                username: `USER#${req.currentUser.username.toLowerCase()}`,
                sort_key: 'PROFILE',
            },
        }));

        if (!user.Item || !await bcrypt.compare(current, user.Item.password_digest)) {
            return res.status(400).json({ error: 'Current password is incorrect' });
        }

        const pw_dig = await bcrypt.hash(newPassword, 10);

        await ddb.send(new UpdateCommand({
            TableName,
            Key: {
                username: `USER#${req.currentUser.username.toLowerCase()}`,
                sort_key: 'PROFILE',
            },
            UpdateExpression: 'SET password_digest = :pw',
            ExpressionAttributeValues: { ':pw': pw_dig },
        }));

        res.json({ status: 'Password Changed!' });
    } catch (err) {
        console.error('Change password error:', err);
        res.status(500).json({ error: 'Something went wrong, please try again' });
    }
});

module.exports = router;
