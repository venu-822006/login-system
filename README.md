# Login System

> Flask authentication starter with email/password sign-in plus Google and GitHub OAuth, backed by MongoDB.

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3-000000?logo=flask)
![MongoDB](https://img.shields.io/badge/MongoDB-47A248?logo=mongodb&logoColor=white)

## Features

- Registration and login with **bcrypt**-hashed passwords
- **JWT** issuance and a protected API route
- **Google** and **GitHub** sign-in via Authlib
- MongoDB user storage (`pymongo`)
- Simple login page and dashboard (Jinja templates)
- Production-ready entry point (`gunicorn`, honours `PORT`)

## Flow

```mermaid
sequenceDiagram
    participant U as User
    participant A as Flask app
    participant P as Google / GitHub
    participant M as MongoDB
    U->>A: POST /register or /login
    A->>M: find / insert user (bcrypt)
    A-->>U: JWT
    U->>A: GET /login/google (or /github)
    A->>P: redirect to provider
    P-->>A: callback with code
    A->>M: upsert user
    A-->>U: redirect to /dashboard
```

## Project structure

```
login-system/
├── app.py              # routes, OAuth setup, JWT helpers
├── templates/
│   ├── login.html
│   └── dashboard.html
├── requirements.txt
└── .env.example
```

## Getting started

```bash
git clone https://github.com/venu-822006/login-system.git
cd login-system

python -m venv venv
source venv/bin/activate         # Windows: venv\Scripts\activate
pip install -r requirements.txt

cp .env.example .env             # fill in your own values
python app.py                    # http://localhost:5000
```

### OAuth setup

| Provider | Callback URL to register |
|---|---|
| Google (Cloud Console, OAuth client) | `http://localhost:5000/login/google/callback` |
| GitHub (Settings, Developer settings, OAuth Apps) | `http://localhost:5000/login/github/callback` |

## Routes

| Method | Path | Description |
|---|---|---|
| GET | `/` | Login page |
| POST | `/register` | Create an account |
| POST | `/login` | Sign in, returns JWT |
| GET | `/login/google`, `/login/github` | Start OAuth flow |
| GET | `/dashboard` | Signed-in landing page |
| GET | `/protected` | Example JWT-protected endpoint |

## Configuration

See `.env.example`: `SECRET_KEY`, `MONGO_URI`, `GOOGLE_CLIENT_ID/SECRET`, `GITHUB_CLIENT_ID/SECRET`.

> Never commit `.env`.
