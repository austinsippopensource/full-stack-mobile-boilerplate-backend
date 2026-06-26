const router = require('express').Router();

// Returns the current user's decoded JWT payload.
// Requires auth middleware. Hit this on app load to restore session state.
router.get('/', async (req, res) => {
    if (req.currentUser) {
        res.json(req.currentUser);
    } else {
        res.json(null);
    }
});

module.exports = router;
