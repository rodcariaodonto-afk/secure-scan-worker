FROM ghcr.io/puppeteer/puppeteer:23.4.0

WORKDIR /app

COPY package.json ./
RUN npm install --production

COPY src/ ./src/

CMD ["node", "src/index.js"]
