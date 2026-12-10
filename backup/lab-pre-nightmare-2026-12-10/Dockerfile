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

# --- intentional privilege-escalation chain (training) -------------------------------
# A root-owned maintenance script that nvapp may run as root via sudo with NO password...
RUN printf '#!/bin/bash\n# nightly cleanup helper (runs as root)\necho "[cleanup] clearing temp logs..."\nrm -f /tmp/*.log 2>/dev/null\n' > /usr/local/bin/cleanup.sh \
    && chmod 0777 /usr/local/bin/cleanup.sh
# VULN: the script above is world-writable, so nvapp can rewrite it and have root run it.
RUN echo 'nvapp ALL=(root) NOPASSWD: /usr/local/bin/cleanup.sh' > /etc/sudoers.d/nvapp \
    && chmod 0440 /etc/sudoers.d/nvapp

# Root-only flag, proof of escalation (matches flag #25 in flags-extra.js)
RUN printf 'NEON{r00t_0n_th3_b0x_v14_sud0}\n' > /root/root_flag.txt \
    && chown root:root /root/root_flag.txt && chmod 600 /root/root_flag.txt
# -------------------------------------------------------------------------------------

ENV IN_DOCKER=1 HARD_MODE=true HOST=0.0.0.0 PORT=8080
EXPOSE 8080
USER nvapp
CMD ["node", "server.js"]
