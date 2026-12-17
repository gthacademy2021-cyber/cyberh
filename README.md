# CyberH Trading Edge
Requires Node.js 22.13+. No packages to install.

    npm start        # open http://localhost:3000 and create your account

Production: run behind an HTTPS reverse proxy with NODE_ENV=production, TRUST_PROXY=1
and ALLOW_SIGNUP=false (after creating your account). Back up cyberh.db*.
Not included: password reset, email verification, 2FA, broker sync.
