FROM node:22-alpine
WORKDIR /app
COPY --chown=node:node . .
ENV HOST=0.0.0.0 PORT=57100
EXPOSE 57100
USER node
CMD ["node", "server.mjs"]
