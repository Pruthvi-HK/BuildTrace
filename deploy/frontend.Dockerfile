ARG NODE_IMAGE=node:24-bookworm-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202
ARG NGINX_IMAGE=nginx:stable-alpine@sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce
FROM ${NODE_IMAGE} AS build
WORKDIR /app
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM ${NGINX_IMAGE}
ARG RELEASE_SHA
LABEL org.opencontainers.image.revision=${RELEASE_SHA}
COPY deploy/nginx/frontend.conf /etc/nginx/nginx.conf
COPY --from=build /app/dist /srv/buildtrace
USER 101:101
ENTRYPOINT ["nginx", "-g", "daemon off;"]
