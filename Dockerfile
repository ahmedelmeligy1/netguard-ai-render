# NetGuard AI - container image.
#
# Build:  docker build -t netguard-ai .
# Run:    docker run --rm -p 5080:5080 -e PORT=5080 -v netguard-data:/data netguard-ai
#
# nmap is installed inside the image, because the scan engine calls the binary directly.
# The database is SQLite on a volume: nothing else is needed to start.
#
# The port comes from the PORT environment variable that hosts such as Render set for you
# (Render's default is 10000). Without PORT the app falls back to 5080, so a plain
# `docker run -p 5080:5080` behaves exactly as before.
#
# Hugging Face Spaces: the Space's README.md declares `app_port: 5080`, which is the port
# below, and Spaces runs the container as user ID 1000 - hence the writable /data below.

FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY . .
RUN dotnet publish src/NetGuard.Web/NetGuard.Web.csproj -c Release -o /app/publish

FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS runtime
# nmap for the scan engine, ca-certificates for the NVD HTTPS calls.
RUN apt-get update \
    && apt-get install -y --no-install-recommends nmap ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY --from=build /app/publish .
# The app scores severity with model.json and has no CVSS fallback, so it is copied in
# explicitly instead of relying on publish defaults.
COPY src/NetGuard.Web/model.json ./model.json

ENV Database__Provider=Sqlite \
    Database__SqlitePath=/data/netguard.db \
    Scan__NmapPath=/usr/bin/nmap \
    DOTNET_RUNNING_IN_CONTAINER=true \
    HOME=/tmp

# The SQLite file lives here, so the scan history survives a container restart.
# Spaces runs the container as user ID 1000, which must be able to write the database.
RUN mkdir -p /data && chmod 777 /data
VOLUME ["/data"]
EXPOSE 5080

# --urls beats the "Urls" entry in appsettings.json, so the same image runs locally on 5080
# and on a host that hands out its own port.
ENTRYPOINT ["/bin/sh", "-c", "exec dotnet NetGuard.Web.dll --urls http://0.0.0.0:${PORT:-5080}"]
