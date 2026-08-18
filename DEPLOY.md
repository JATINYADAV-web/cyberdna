# CyberDNA — Free Render + Vercel Deployment

## Architecture

- **Vercel:** static frontend (`frontend/`)
- **Render:** FastAPI backend (`backend/`)
- **Database:** SQLite inside the Render container for demo use

> Important: Render free services have ephemeral filesystems. SQLite data can be lost when the service is redeployed or restarted. For a resume/demo deployment this is acceptable; for persistent production data, move the database to a managed persistent database.

## 1. Push to GitHub

Create a GitHub repository and upload the contents of this project.

## 2. Deploy backend to Render

### Option A — Blueprint

Render can read the included `render.yaml`. Create a new Blueprint from the repository and deploy `cyberdna-api`.

### Option B — Dashboard

Create **New → Web Service**, select the repository, and configure:

- Runtime: **Docker**
- Dockerfile path: `backend/Dockerfile`
- Instance type: **Free**
- Health check path: `/health`

The Dockerfile uses Render's `$PORT` automatically.

The intended service name is `cyberdna-api`, which produces a URL like:

`https://cyberdna-api.onrender.com`

## 3. Test backend

Open:

- `https://cyberdna-api.onrender.com/health`
- `https://cyberdna-api.onrender.com/docs`

The first request can take a little longer because free Render web services spin down after inactivity.

## 4. Deploy frontend to Vercel

Create a new Vercel project from the same GitHub repository. Set the **Root Directory** to:

`frontend`

No build command is required. Deploy as a static site.

The frontend already points to:

`https://cyberdna-api.onrender.com`

If you used another Render service name, edit the `API` fallback in `frontend/index.html` and redeploy Vercel.

## 5. CORS

The backend currently allows cross-origin requests. For a stricter deployment, change the Render environment variable `CORS_ORIGINS` from `*` to your Vercel URL, for example:

`https://cyberdna.vercel.app`

## 6. Demo

Open the Vercel URL. Use **Load Anomaly Preset** and then **Send Event**. The dashboard should call the Render API and display the resulting deviation score, alerts, and event history.

## 7. Troubleshooting

### CORS error
Set `CORS_ORIGINS` on Render to the exact Vercel origin, then redeploy.

### Network request failed
Open the Render `/health` URL first. If it is waking from sleep, wait for it to respond and then reload the Vercel page.

### 404 from the API
Confirm the frontend fallback URL matches your actual Render service URL.
