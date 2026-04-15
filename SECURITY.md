Security setup

1. Set JWT secret before starting the server.
PowerShell example:
$env:JWT_SECRET='replace-with-a-long-random-secret'
$env:JWT_EXPIRES_IN='1h'
npm start

2. For production, run behind HTTPS and avoid using localStorage for auth tokens.
3. Login endpoints are rate-limited to 5 attempts per 15 minutes per IP.
