# CyberShield Backend Setup

## 1. Install Node.js
- Install Node.js 18 or newer.

## 2. Install dependencies
```bash
npm install
```

## 3. Create environment file
- Copy `.env.example` to `.env`
- Fill in your real SMTP values

Example:
```env
PORT=3000
MONGODB_URI=mongodb://127.0.0.1:27017/cybershield-pro
MONGODB_DB=cybershield-pro
JWT_SECRET=replace-this-with-a-long-random-secret
USER_JWT_EXPIRES_IN=7d
ADMIN_JWT_EXPIRES_IN=8h
APP_BASE_URL=http://127.0.0.1:5500
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_SECURE=false
SMTP_ALLOW_SELF_SIGNED=false
SMTP_USER=your-email@example.com
SMTP_PASS=your-app-password
ADMIN_EMAIL=admin@cyber.com
ADMIN_PASSWORD=Admin@123
```

## 4. Start the API
```bash
npm run dev
```

## 4.1 Start MongoDB
- Make sure a local MongoDB server is running before starting the API.
- Default connection used by the app: `mongodb://127.0.0.1:27017/cybershield-pro`

## SMTP certificate note
- If password reset mail fails with `self-signed certificate in certificate chain`, your local network, antivirus, or proxy is likely intercepting TLS.
- For local development only, set `SMTP_ALLOW_SELF_SIGNED=true` in `.env`, then restart the backend.

## 5. Serve the frontend
- Open the project with Live Server or any local static server.
- The frontend will automatically try `http://localhost:3000/api`.

## What works after setup
- Password reset API
- Real email sending if SMTP is configured
- Website scan API
- Payment fraud scan API
- OTP fraud scan API
- Password security API
- Email fraud API
- JWT user/admin authentication
- MongoDB-backed users, scan history, complaints, feedback, login events, and activity logs
- Admin stats API

## Important note
- Even with the backend, scan results are still heuristic analysis.
- For stronger real-world detection, you should later add:
  - Google Safe Browsing
  - VirusTotal
  - phishing/domain reputation feeds
  - real email header/link inspection
