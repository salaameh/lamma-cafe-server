FROM node:24-alpine
WORKDIR /app
COPY package.json ./
COPY src ./src
RUN mkdir -p /data
ENV PORT=8787 HOST=0.0.0.0 DB_PATH=/data/lamma.db
VOLUME ["/data"]
EXPOSE 8787
CMD ["node","src/server.js"]
