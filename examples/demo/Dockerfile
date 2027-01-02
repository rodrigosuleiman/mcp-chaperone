# The image of the demo: the gateway built from this checkout, with the demo's files next to
# it. Build it from the root of the repository:
#
#   docker build --file examples/demo/Dockerfile .
#
# It is an image for the demo, not for running the gateway: it carries the development
# dependencies, which the build and the demo's agent and server (built with the MCP SDK) need.
FROM node:24-bookworm-slim

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci

COPY tsconfig.json tsconfig.build.json ./
COPY scripts ./scripts
COPY src ./src
RUN npm run build \
  && printf '#!/bin/sh\nexec node /app/dist/cli/bin.js "$@"\n' > /usr/local/bin/chaperone \
  && chmod 0755 /usr/local/bin/chaperone

COPY examples/demo ./examples/demo

# Every `chaperone` command in the container reads the demo's configuration.
ENV CHAPERONE_CONFIG=/app/examples/demo/chaperone.config.yaml

USER node

CMD ["node", "examples/demo/demo.ts"]
