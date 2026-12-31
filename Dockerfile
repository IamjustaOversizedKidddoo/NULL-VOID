# NULL//VOID — container image for the training lab.
# Intentionally vulnerable: only run it gated (ACCESS_GATE / GATE_PASSWORD) off localhost.
FROM node:24-slim

WORKDIR /app

# Install dependencies first for better layer caching.
COPY package.json package-lock.json* ./
RUN npm install --omit=dev && npm cache clean --force

# App source.
COPY . .

# Persistent data lives here (mount a volume). The sqlite DB and uploads go under these.
RUN mkdir -p /app/data /app/uploads

ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=8080 \
    DB_FILE=/app/data/neon.db \
    TRUST_PROXY=1 \
    ACCESS_GATE=true

EXPOSE 8080

# Default to the safety gate ON. Supply GATE_PASSWORD at run time.
CMD ["node", "server.js"]
