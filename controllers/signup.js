const router = require('express').Router();
const bcrypt = require('bcrypt');
const crypto = require('crypto');
const { v4: uuidv4 } = require('uuid');
const { Resend } = require('resend');
const ddb = require('../config/dynamodb');
const { GetCommand, PutCommand, UpdateCommand } = require('@aws-sdk/lib-dynamodb');
const { validatePassword } = require('../utils/passwordValidation');

const TableName = process.env.DYNAMODB_TABLE_NAME;

// Request signup — creates unverified user and sends confirmation email
router.post('/', async (req, res) => {
    const pwError = validatePassword(req.body.password || '');
    if (pwError) return res.status(400).json({ error: pwError });

    try {
        let existing = await ddb.send(new GetCommand({
            TableName,
            Key: {
                username: `USER#${req.body.email.toLowerCase()}`,
                sort_key: 'PROFILE',
            },
        }));

        if (existing.Item && existing.Item.email_verified) {
            return res.status(409).json({
                error: 'An account with this email already exists. Use "Forgot Password" if you need to reset your password.',
            });
        }

        const emailToken = uuidv4();
        const token = crypto.createHash('sha256').update(emailToken + req.body.email).digest('hex');
        const hashedToken = await bcrypt.hash(token, 10);
        const expiresAt = new Date(Date.now() + 1000 * 60 * 60).toISOString(); // 1 hour
        const pw_dig = await bcrypt.hash(req.body.password, 10);

        // Overwrites any previous unconfirmed signup attempt for this email
        await ddb.send(new PutCommand({
            TableName,
            Item: {
                username: `USER#${req.body.email.toLowerCase()}`,
                sort_key: 'PROFILE',
                password_digest: pw_dig,
                email_verified: false,
                email_confirm: { email_token: hashedToken, expire_date: expiresAt },
                roles: 'User',
                createdAt: new Date().toISOString(),
            },
        }));

        const confirmationLink = `${process.env.FRONTEND_URL}/confirm-email?mobile=true&token=${token}&email=${req.body.email.toLowerCase()}`;

        const resend = new Resend(process.env.RESEND_API_KEY);
        await resend.emails.send({
            from: `${process.env.APP_NAME} <noreply@${process.env.EMAIL_DOMAIN}>`,
            to: req.body.email.toLowerCase(),
            subject: 'Confirm your email',
            html: `
                <p>Hi ${req.body.email.toLowerCase()},</p>
                <p>Please confirm your email by clicking the link below:</p>
                <a href="${confirmationLink}">${confirmationLink}</a>
                <p>This link expires in 1 hour. Only the most recent confirmation link is valid.</p>
            `,
        });

        res.status(200).json({
            message: 'Confirmation email sent. Please check your inbox and spam folder.',
        });
    } catch (err) {
        console.error('Signup error:', err);
        res.status(500).json({ error: 'Something went wrong, please try again' });
    }
});

// Confirm email via link
router.get('/confirm', async (req, res) => {
    const { token, email } = req.query;
    if (!token || !email) {
        return res.status(400).json({ error: 'Invalid link' });
    }

    try {
        let record = await ddb.send(new GetCommand({
            TableName,
            Key: {
                username: `USER#${email.toLowerCase()}`,
                sort_key: 'PROFILE',
            },
        }));

        if (!record.Item) {
            return res.status(404).json({ error: 'No signup attempt found for this email' });
        }

        const tokenMatches = await bcrypt.compare(token, record.Item.email_confirm.email_token);
        const isNotExpired = new Date() < new Date(record.Item.email_confirm.expire_date);

        if (!tokenMatches || !isNotExpired) {
            return res.status(400).json({ error: 'Invalid or expired confirmation link' });
        }

        await ddb.send(new UpdateCommand({
            TableName,
            Key: {
                username: `USER#${email.toLowerCase()}`,
                sort_key: 'PROFILE',
            },
            UpdateExpression: 'SET email_verified = :v',
            ExpressionAttributeValues: { ':v': true },
        }));

        return res.status(200).json({ message: 'Email confirmed. Please log in.' });
    } catch (err) {
        console.error('Email confirm error:', err);
        res.status(500).json({ error: 'Something went wrong, please try again' });
    }
});

// Resend confirmation email for an unverified account
router.post('/resend', async (req, res) => {
    const email = req.body.email?.toLowerCase();
    if (!email) return res.status(400).json({ error: 'Email is required' });

    try {
        let record = await ddb.send(new GetCommand({
            TableName,
            Key: {
                username: `USER#${email}`,
                sort_key: 'PROFILE',
            },
        }));

        // Return the same success message whether the account exists or not
        // to avoid leaking which emails are registered
        if (!record.Item || record.Item.email_verified) {
            return res.status(200).json({ message: 'If that email has a pending confirmation, a new link has been sent.' });
        }

        const emailToken = uuidv4();
        const token = crypto.createHash('sha256').update(emailToken + email).digest('hex');
        const hashedToken = await bcrypt.hash(token, 10);
        const expiresAt = new Date(Date.now() + 1000 * 60 * 60).toISOString();

        await ddb.send(new UpdateCommand({
            TableName,
            Key: { username: `USER#${email}`, sort_key: 'PROFILE' },
            UpdateExpression: 'SET email_confirm = :c',
            ExpressionAttributeValues: {
                ':c': { email_token: hashedToken, expire_date: expiresAt },
            },
        }));

        const confirmationLink = `${process.env.FRONTEND_URL}/confirm-email?mobile=true&token=${token}&email=${email}`;

        const resend = new Resend(process.env.RESEND_API_KEY);
        await resend.emails.send({
            from: `${process.env.APP_NAME} <noreply@${process.env.EMAIL_DOMAIN}>`,
            to: email,
            subject: 'Confirm your email (resent)',
            html: `
                <p>Hi ${email},</p>
                <p>Here is a new confirmation link:</p>
                <a href="${confirmationLink}">${confirmationLink}</a>
                <p>This link expires in 1 hour. Only this most recent link is valid.</p>
            `,
        });

        res.status(200).json({ message: 'If that email has a pending confirmation, a new link has been sent.' });
    } catch (err) {
        console.error('Resend confirmation error:', err);
        res.status(500).json({ error: 'Something went wrong, please try again' });
    }
});

module.exports = router;
