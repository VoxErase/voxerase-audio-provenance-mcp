FROM node:22-alpine

RUN apk add --no-cache ffmpeg

WORKDIR /app

COPY package.json ./
RUN npm install --omit=dev --ignore-scripts

COPY bin ./bin
COPY src ./src
COPY LICENSE README.md glama.json server.json smithery.yaml ./

ENTRYPOINT ["node", "./bin/cli.js"]
