FROM node:22-slim

WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev || npm install --omit=dev
COPY src ./src

ENV NODE_ENV=production
ENV PORT=3847
ENV HOST=0.0.0.0

EXPOSE 3847
CMD ["node", "src/server.js"]
