FROM node:22-bookworm-slim AS potbuild
WORKDIR /pot
RUN apt-get update \
 && apt-get install -y --no-install-recommends curl ca-certificates \
 && curl -L https://github.com/Brainicism/bgutil-ytdlp-pot-provider/archive/refs/tags/2.0.2.tar.gz -o /tmp/pot.tgz \
 && tar xzf /tmp/pot.tgz --strip-components=1 \
 && rm /tmp/pot.tgz \
 && cd server && npm ci --no-audit --no-fund && npx tsc && npm prune --omit=dev \
 && apt-get clean && rm -rf /var/lib/apt/lists/*

# Obscura engine: build the media-playback-patched source (upstream base commit
# + vendored patch, see patches/obscura-media-patch.diff) instead of downloading
# the unpatched prebuilt release binary.
FROM rust:1.100-slim-bookworm AS obscurabuild
WORKDIR /obscura
RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates cmake g++ make perl pkg-config curl python3 libclang-dev clang \
 && git clone https://github.com/h4ckf0r0day/obscura . \
 && git checkout 5d0995ae8118f00db92d711188a15788d3ad0924 \
 && apt-get clean && rm -rf /var/lib/apt/lists/*
COPY patches/obscura-media-patch.diff /tmp/obscura-media-patch.diff
RUN git apply /tmp/obscura-media-patch.diff \
 && cargo build --release -p obscura-cli --features render,stealth

FROM node:22-bookworm-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends ffmpeg python3 curl ca-certificates \
    libcairo2 libpango-1.0-0 libpangocairo-1.0-0 libjpeg62-turbo libgif7 librsvg2-2 \
 && curl -L https://github.com/yt-dlp/yt-dlp/releases/latest/download/yt-dlp -o /usr/local/bin/yt-dlp \
 && chmod +x /usr/local/bin/yt-dlp \
 && mkdir -p /root/.config/yt-dlp/plugins \
 && curl -fL https://github.com/Brainicism/bgutil-ytdlp-pot-provider/releases/download/2.0.2/bgutil-ytdlp-pot-provider.zip -o /root/.config/yt-dlp/plugins/bgutil-ytdlp-pot-provider.zip \
 && apt-get clean && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npx playwright install --with-deps chromium
COPY server.js browser-backend.js oauth.js proc.js ./
COPY --from=obscurabuild /obscura/target/release/obscura /usr/local/bin/obscura
COPY --from=potbuild /pot/server/build /pot/build
COPY --from=potbuild /pot/server/node_modules /pot/node_modules

ENV PORT=8080
EXPOSE 8080
# This release runs the app process only. The POT provider stages above remain
# in the image but nothing starts them: the provider and the Obscura engine must
# never share a run (memory ceiling), and no current flow needs it.
CMD ["node", "server.js"]
