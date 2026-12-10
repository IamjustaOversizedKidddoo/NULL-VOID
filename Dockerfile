# NULL//VOID training lab — containerised with an intentional privilege-escalation path.
# For localhost practice ONLY. Never expose this container to a network you do not control.
#
# node:sqlite (used by db.js) is built in and unflagged on Node 24 (matches the host).
FROM node:24-slim

# sudo is needed for the (deliberately misconfigured) escalation path below
RUN apt-get update \
    && apt-get install -y --no-install-recommends sudo curl ca-certificates procps \
    && rm -rf /var/lib/apt/lists/*

# unprivileged user the web app runs as; a web RCE lands you here first
RUN useradd -m -s /bin/bash nvapp

WORKDIR /app
COPY package*.json ./
RUN npm install --omit=dev || npm install
COPY . .
RUN chown -R nvapp:nvapp /app

# --- intentional privilege-escalation chain (training, NIGHTMARE) --------------------
# A root-owned maintenance script nvapp may run as root via sudo (NOPASSWD).
# This time the script itself is NOT writable (0755, root-owned)...
RUN printf '#!/bin/bash\n# nightly backup helper (runs as root)\necho "[backup] starting..."\nfor h in /opt/nv/hooks/*.sh; do [ -f "$h" ] && . "$h"; done\necho "[backup] done"\n' > /usr/local/bin/backup.sh \
    && chown root:root /usr/local/bin/backup.sh && chmod 0755 /usr/local/bin/backup.sh
# ...but it SOURCES every hook in /opt/nv/hooks, a directory nvapp owns.
# VULN: nvapp drops a *.sh payload into the hooks dir, then `sudo backup.sh` runs it as root.
RUN mkdir -p /opt/nv/hooks && chown -R nvapp:nvapp /opt/nv/hooks && chmod 0775 /opt/nv/hooks
RUN echo 'nvapp ALL=(root) NOPASSWD: /usr/local/bin/backup.sh' > /etc/sudoers.d/nvapp \
    && chmod 0440 /etc/sudoers.d/nvapp

# Root-only SHARD for flag #25 (0600). The NEON flag itself only comes out of the /vault chain.
RUN node -e "require('fs').writeFileSync('/root/shard25.txt', require('/app/nightmare').shardFor(25)+'\n')" \
    && chown root:root /root/shard25.txt && chmod 600 /root/shard25.txt
# -------------------------------------------------------------------------------------

ENV IN_DOCKER=1 HARD_MODE=true HOST=0.0.0.0 PORT=8080
EXPOSE 8080
USER nvapp
CMD ["node", "server.js"]
