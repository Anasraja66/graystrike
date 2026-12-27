# GrayStrike Production Deployment Guide

All backend services (FastAPI + Z3 SMT + AI Agent Runtime Firewall + Safe MCP Server) and the Next.js 16 frontend (`web/`) are containerized and ready for deployment.

---

## 1. Push Latest Code to GitHub
Authenticate via Git Credential Manager or SSH in your local terminal (never embed tokens inside git remote URLs or source files):

```powershell
cd "c:\Users\Dell\Downloads\cybersecurity Anas technology\apt-agents"
git push origin main
```

---

## 2. Option A — Deploy on Your Own VPS (Docker Compose + HTTPS Nginx)
1. SSH into your Ubuntu/Debian VPS and clone the repository:
   ```bash
   git clone https://github.com/Anasraja66/graystrike.git
   cd graystrike
   ```
2. Create a production `.env` file with a strong `SECRET_KEY` and your domain in `ALLOWED_ORIGINS`:
   ```bash
   cat <<'EOF' > .env
   SECRET_KEY=replace_with_64_char_random_hex_secret
   ENVIRONMENT=production
   DEBUG=false
   ALLOWED_ORIGINS=https://graystrike.co.uk,https://www.graystrike.co.uk
   EOF
   ```
3. Build and start Postgres, Redis, FastAPI (`:8000`), and Next.js (`:3000`):
   ```bash
   docker compose up -d --build
   ```
4. Point Nginx reverse proxy (`proxy_pass http://127.0.0.1:3000;`) to your domain and enable free HTTPS via Certbot:
   ```bash
   sudo certbot --nginx -d graystrike.co.uk -d www.graystrike.co.uk
   ```

---

## 3. Option B — Deploy via Render Blueprint (`render.yaml`) or Railway
- **Render:** Connect `Anasraja66/graystrike` in the Render Dashboard → **New → Blueprint** (`render.yaml` deploys both `graystrike-api` and `graystrike-web`).
- **Railway:** Deploy the repo root (`railway.json` + `Dockerfile`) for the FastAPI API and add a second service rooted at `web/` with `API_INTERNAL_URL=https://<your-api-url>`.
