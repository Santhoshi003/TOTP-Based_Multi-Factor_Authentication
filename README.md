# TOTP-Based Multi-Factor Authentication Service

A production-ready Multi-Factor Authentication (MFA) system built from scratch using the **TOTP (Time-Based One-Time Password) algorithm (RFC 6238)**.
This project demonstrates secure authentication practices including rate limiting, replay protection, recovery codes, and audit logging.

---

## Features

* TOTP Authentication (RFC 6238)
* QR Code Enrollment (Google Authenticator compatible)
* Rate Limiting using Redis
* Replay Attack Prevention
* Account Lockout after Failed Attempts
* Recovery Codes (single-use)
* Security Audit Logging
* Fully Dockerized (PostgreSQL + Redis + API)
* React Frontend Security Console

---

## Architecture

```id="arch1"
Frontend (React - Port 3001)
        │
        │ HTTP API
        ▼
Backend (Node.js - Port 3000)
        │
        ├── PostgreSQL (User data, secrets, logs)
        │
        └── Redis (Rate limiting, replay protection)
```

---

## Tech Stack

* Frontend: React.js
* Backend: Node.js (Express)
* Database: PostgreSQL
* Cache: Redis
* Containerization: Docker & Docker Compose
* Security: TOTP (HMAC-SHA1), Base32 Encoding

---

## Project Structure

```id="struct1"
mfa-service
│
├── backend
│   ├── Dockerfile
│   ├── package.json
│   └── src/server.js
│
├── frontend
│
├── seeds
│   └── 01-init.sql
│
├── docker-compose.yml
├── submission.json
└── .env.example
```

---

## Setup Instructions

### 1. Clone Repository

```id="clone1"
git clone https://github.com/Santhoshi003/TOTP-Based_Multi-Factor_Authentication.git
cd TOTP-Based_Multi-Factor_Authentication
```

---

### 2. Run Backend

```id="run1"
docker-compose up --build
```

Services:

* API → http://localhost:3000
* PostgreSQL → 5432
* Redis → 6379

---

### 3. Run Frontend

```id="run2"
cd frontend
npm install
npm start
```

Frontend:

```
http://localhost:3001
```

---

## MFA Flow

1. Click **Enable MFA**
2. Scan QR Code using an authenticator app
3. Enter the 6-digit code
4. Backend verifies using TOTP
5. MFA is enabled
6. Recovery codes are generated

---

## API Endpoints

* `POST /api/mfa/enroll`
* `POST /api/mfa/verify`
* `POST /api/mfa/recover`
* `GET /api/users/:id/audit-log`
* `POST /api/mfa/users/:id/unlock`

---

## Security Features

* TOTP generation using HMAC-SHA1
* Base32 secret encoding
* Clock skew tolerance (t-1, t, t+1)
* Replay attack prevention using Redis
* Rate limiting (5 attempts per minute)
* Account lockout after repeated failures
* Recovery codes hashed with SHA-256
* Audit logging for security events

---

## Test User

```
Email: testuser@example.com
Password: password123
```

---

## Environment Variables

```id="env1"
DATABASE_URL=postgres://postgres:postgres@db:5432/mfa_db
REDIS_URL=redis://redis:6379
JWT_SECRET=your_secret
API_PORT=3000
```

---

## Learning Outcomes

* Implemented TOTP algorithm from scratch (RFC 6238)
* Understood HMAC-SHA1 and dynamic truncation
* Designed secure authentication workflows
* Used Redis for rate limiting and replay protection
* Built a production-style MFA system

---

## Author

Santhoshi
GitHub: https://github.com/Santhoshi003
