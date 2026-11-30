# ---- Сборка Rust-сервера ----
FROM rust:1.83-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY backend/ ./backend/
WORKDIR /build/backend
RUN cargo build --release

# ---- Рантайм ----
FROM debian:bookworm-slim
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=build /build/backend/target/release/black-shop-server ./black-shop-server
COPY frontend/ ./frontend/
ENV FRONTEND_DIR=/app/frontend DB_PATH=/app/data/blackshop.db PORT=8080
EXPOSE 8080
CMD ["./black-shop-server"]
