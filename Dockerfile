FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Install system dependencies required by Playwright Chromium & healthchecks
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    wget \
    libatomic1 \
    gnupg \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Install Python dependencies
COPY requirements.txt .
RUN pip install --upgrade pip && pip install -r requirements.txt

# Install Playwright Chromium browser and OS libraries
RUN playwright install --with-deps chromium

# Copy project source code
COPY .streamlit/ ./.streamlit/
COPY qa_pilot/ ./qa_pilot/
COPY target_app/ ./target_app/
COPY backend/ ./backend/
COPY ui/ ./ui/
COPY tests/ ./tests/

EXPOSE 8000 8001 8501

# Default command (overridden per service in docker-compose.yml)
CMD ["uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8001"]