# Dev server for the dashboard. npm runs only at build time; at runtime it serves the Vite
# dev server and proxies /api to the backend over the `web` network. Not on the lab.
FROM node:20-bookworm-slim
WORKDIR /app
COPY package.json ./
RUN npm install --no-audit --no-fund
COPY . .
EXPOSE 5173
CMD ["npm", "run", "dev", "--", "--host"]
