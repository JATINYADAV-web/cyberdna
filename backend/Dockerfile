FROM python:3.11-slim

WORKDIR /srv

COPY backend/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

COPY backend/app ./app
COPY backend/blocklist_ips.txt ./blocklist_ips.txt
COPY frontend ./frontend

ENV DATABASE_URL=sqlite:///./data/cyberdna.db
RUN mkdir -p /srv/data
VOLUME ["/srv/data"]

EXPOSE 10000
CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-10000}"]
