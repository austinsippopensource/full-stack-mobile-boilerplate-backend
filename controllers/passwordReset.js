const router = require('express').Router();
const bcrypt = require('bcrypt');
const crypto = require('crypto');
const { v4: uuidv4 } = require('uuid');
const { Resend } = require('resend');
const ddb = require('../config/dynamodb');
const { GetCommand, PutCommand, UpdateCommand, DeleteCommand } = require('@aws-sdk/lib-dynamodb');
const { validatePassword } = require('../utils/passwordValidation');

const TableName = process.env.DYNAMODB_TABLE_NAME;

// Request password reset email
router.post('/', async (req, res) => {
    try {
        let user = await ddb.send(new GetCommand({
            TableName,
            Key: {
                username: `USER#${req.body.email.toLowerCase()}`,
                sort_key: 'PROFILE',
            },
        }));

        if (!user.Item) {
            // Return 200 even when no user found to avoid email enumeration
            return res.status(200).json({
                message: 'If an account exists for that email, a reset link has been sent.',
            });
        }

        const emailToken = uuidv4();
        const token = crypto.createHash('sha256').update(emailToken + req.body.email).digest('hex');
        const hashedToken = await bcrypt.hash(token, 10);
        const expiresAt = new Date(Date.now() + 1000 * 60 * 60).toISOString(); // 1 hour

        await ddb.send(new PutCommand({
            TableName,
            Item: {
                username: `USER#${req.body.email.toLowerCase()}`,
                sort_key: 'PASSWORD_RESET',
                reset_request_token: hashedToken,
                expire_date: expiresAt,
            },
        }));

        const resetLink = `${process.env.FRONTEND_URL}/resetpassword?token=${token}&email=${req.body.email.toLowerCase()}`;

        const resend = new Resend(process.env.RESEND_API_KEY);
        await resend.emails.send({
            from: `${process.env.APP_NAME} <noreply@${process.env.EMAIL_DOMAIN}>`,
            to: req.body.email.toLowerCase(),
            subject: 'Password Reset Request',
            html: `
                <p>Hi ${req.body.email.toLowerCase()},</p>
                <p>Reset your password using the link below:</p>
                <a href="${resetLink}">${resetLink}</a>
                <p>This link expires in 1 hour. If you did not request this, you can safely ignore it.</p>
                <p>Only the most recent reset link is valid.</p>
            `,
        });

        res.status(200).json({
            message: 'If an account exists for that email, a reset link has been sent.',
        });
    } catch (err) {
        console.error('Password reset request error:', err);
        res.status(500).json({ error: 'Something went wrong, please try again' });
    }
});

// Submit new password using reset token
router.post('/reset', async (req, res) => {
    const { token, email, newPassword, confirm } = req.body;

    if (!token || !email || !newPassword || !confirm) {
        return res.status(400).json({ error: 'All fields are required' });
    }

    const pwError = validatePassword(newPassword);
    if (pwError) return res.status(400).json({ error: pwError });

    if (newPassword !== confirm) {
        return res.status(400).json({ error: 'Passwords must match' });
    }

    try {
        let resetRecord = await ddb.send(new GetCommand({
            TableName,
            Key: {
                username: `USER#${email.toLowerCase()}`,
                sort_key: 'PASSWORD_RESET',
            },
        }));

        if (!resetRecord.Item) {
            return res.status(404).json({ error: 'No password reset was requested for this email' });
        }

        const tokenMatches = await bcrypt.compare(token, resetRecord.Item.reset_request_token);
        const isNotExpired = new Date() < new Date(resetRecord.Item.expire_date);

        if (!tokenMatches || !isNotExpired) {
            return res.status(400).json({ error: 'Invalid or expired reset link' });
        }

        const pw_dig = await bcrypt.hash(newPassword, 10);

        await ddb.send(new UpdateCommand({
            TableName,
            Key: {
                username: `USER#${email.toLowerCase()}`,
                sort_key: 'PROFILE',
            },
            UpdateExpression: 'SET password_digest = :pw',
            ExpressionAttributeValues: { ':pw': pw_dig },
        }));

        await ddb.send(new DeleteCommand({
            TableName,
            Key: {
                username: `USER#${email.toLowerCase()}`,
                sort_key: 'PASSWORD_RESET',
            },
        }));

        res.status(200).json({ status: 'Password changed successfully' });
    } catch (err) {
        console.error('Password reset error:', err);
        res.status(500).json({ error: 'Something went wrong, please try again' });
    }
});

module.exports = router;
