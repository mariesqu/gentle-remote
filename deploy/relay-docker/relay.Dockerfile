FROM node:24.22.2-bookworm AS build
WORKDIR /orca
RUN git init && git fetch --depth=1 https://github.com/stablyai/orca.git 8e2fc8760f659832fbe5e1d948526348839034f4 \
    && git checkout --detach FETCH_HEAD \
    && test "$(git rev-parse HEAD)" = 8e2fc8760f659832fbe5e1d948526348839034f4
WORKDIR /orca/cloud
RUN npm install -g --ignore-scripts --no-audit --no-fund pnpm@12.18.0 \
    && test "$(pnpm --version)" = 12.18.0 \
    && pnpm --filter @orca-cloud/relay... install --frozen-lockfile --ignore-scripts --prod=false \
    && pnpm --filter @orca-cloud/postgres-schema build \
    && pnpm --filter @orca-cloud/relay-contract build \
    && pnpm --filter @orca-cloud/relay build \
    && pnpm --filter @orca-cloud/relay... install --frozen-lockfile --ignore-scripts --prod --force

FROM node:24.22.2-bookworm-slim
WORKDIR /orca/cloud
COPY --from=build /orca/LICENSE /orca/LICENSE
COPY --from=build /orca/cloud/node_modules node_modules
COPY --from=build /orca/cloud/apps/relay apps/relay
COPY --from=build /orca/cloud/packages packages
RUN install -d -m 0700 -o node -g node /var/lib/gentle-orca-relay \
    && touch /var/lib/gentle-orca-relay/.volume-seed
USER node
CMD ["node", "apps/relay/dist/index.js"]
