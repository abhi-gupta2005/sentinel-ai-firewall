# Single-container public demo: the Next.js dashboard is the only public port;
# the API listens on 127.0.0.1 inside the container and is reached through the
# dashboard's server-side proxy. Used by render.yaml (and any Docker host).
#   docker build -t sentinel-ai . && docker run -p 3000:3000 sentinel-ai

FROM node:22-slim AS web
WORKDIR /web
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
ENV NEXT_TELEMETRY_DISABLED=1
RUN npm run build

FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 \
    NODE_ENV=production NEXT_TELEMETRY_DISABLED=1
COPY --from=web /usr/local/bin/node /usr/local/bin/node
WORKDIR /app/backend
COPY backend/requirements.txt .
RUN pip install -r requirements.txt
COPY backend/app ./app
COPY backend/policies ./policies
COPY --from=web /web/.next/standalone /app/web
COPY --from=web /web/.next/static /app/web/.next/static
COPY deploy/start.sh /app/start.sh
RUN useradd --create-home --uid 10001 sentinel \
    && mkdir -p /app/backend/data && chown sentinel /app/backend/data \
    && chmod +x /app/start.sh
USER sentinel
EXPOSE 3000
CMD ["/app/start.sh"]
