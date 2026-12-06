# QA-Pilot

## Configuration

Create a local `.env` file (do not commit it) and set your own required credentials:

- `GOOGLE_API_KEY`: Google Generative AI API key used by the agents.
- `API_ACCESS_TOKEN`: required bearer token shared by the UI and backend. Generate
  a unique value with `python -c "import secrets; print(secrets.token_urlsafe(32))"`.
  Do not use a shared or placeholder token.
- `TARGET_APP_URL`: optional target URL shown by the UI; defaults to
  `http://target_app:8000` for Docker Compose networking.
- `GEMINI_MODEL`: optional Gemini model ID; defaults to
  `gemini-3.5-flash-lite`.

The backend stores LangGraph checkpoints in a named Docker volume, so paused and
completed run state survives backend container rebuilds. The volume is removed
only when explicitly deleting volumes with `docker compose down -v`.



## Docker Hub & Deployment

The unified pre-built container image for all three services (`target_app`, `backend`, and `ui`) is hosted on Docker Hub:

- **Docker Hub Repository:** `https://hub.docker.com/r/umarabanday/qa-pilot`
- **Pull Command:** `docker pull umarabanday/qa-pilot:latest`

### Option A: Pull & Run from Docker Hub (Recommended)
```powershell
# Create .env from .env.example and add your GOOGLE_API_KEY and API_ACCESS_TOKEN
docker compose up -d


## Start the Docker stack

In PowerShell:

```powershell
# Create/edit .env with your credentials before starting the stack.
docker compose up -d --build
docker compose ps
# For later starts when images are already built:
docker compose up -d
```

The UI is available at `http://localhost:8501`, the backend docs at
`http://localhost:8001/docs`, and the target app at `http://localhost:8000`.
To rebuild only the backend after code changes, run
`docker compose up -d --build backend`; its named checkpoint volume is retained.

## Capstone links

- Docker Hub Image: `docker pull <your-username>/qa-pilot-capstone:latest`
- Demo Video: Google Drive / Loom / YouTube link (verify sharing access before submitting).