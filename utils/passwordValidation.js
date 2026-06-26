const RULES = [
    { test: (p) => p.length >= 8,            message: 'at least 8 characters' },
    { test: (p) => /[A-Z]/.test(p),          message: 'at least one uppercase letter' },
    { test: (p) => /[a-z]/.test(p),          message: 'at least one lowercase letter' },
    { test: (p) => /[0-9]/.test(p),          message: 'at least one number' },
    { test: (p) => /[^A-Za-z0-9]/.test(p),   message: 'at least one special character (!@#$%^&* etc.)' },
];

// Returns an error string if invalid, or null if the password passes all rules.
function validatePassword(password) {
    for (const rule of RULES) {
        if (!rule.test(password)) {
            return `Password must contain ${rule.message}`;
        }
    }
    return null;
}

module.exports = { validatePassword };
