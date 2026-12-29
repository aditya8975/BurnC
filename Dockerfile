FROM node:22-bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends tor && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev
COPY server.js start.sh torrc ./
COPY src/relay.js src/
COPY public public
USER node
CMD ["sh", "start.sh"]
