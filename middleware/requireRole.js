// Role-based access control middleware.
// Use after requireAuth so req.currentUser is already set.
//
// Single role:   app.use('/api/admin', requireAuth, requireRole('Admin'), ...)
// Multiple roles: app.use('/api/staff', requireAuth, requireRole('Admin', 'Staff'), ...)

function requireRole(...allowedRoles) {
    return (req, res, next) => {
        if (!req.currentUser) {
            return res.status(401).json({ error: 'Not authenticated' });
        }
        if (!allowedRoles.includes(req.currentUser.roles)) {
            return res.status(403).json({ error: 'Insufficient permissions' });
        }
        next();
    };
}

module.exports = requireRole;
