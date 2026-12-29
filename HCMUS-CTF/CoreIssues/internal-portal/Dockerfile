FROM mcr.microsoft.com/dotnet/sdk:10.0.100 AS build
WORKDIR /src

RUN apt-get update \
    && apt-get install -y --no-install-recommends gcc libc6-dev \
    && rm -rf /var/lib/apt/lists/*

COPY Directory.Packages.props *.csproj ./
RUN dotnet restore *.csproj

COPY . .
RUN gcc -O2 -s -o /out-readflag readflag.c
RUN dotnet publish *.csproj -c Release -o /out --no-restore

FROM mcr.microsoft.com/dotnet/sdk:10.0.100
WORKDIR /app
COPY --from=build /out ./
COPY --from=build /out-readflag /readflag
RUN useradd -m -u 10001 ctf \
    && printf 'flag{fake-flag}\n' > /flag.txt \
    && chown root:root /flag.txt \
    && chmod 0400 /flag.txt \
    && chown root:root /readflag \
    && chmod 4555 /readflag
USER ctf
ENV ASPNETCORE_URLS=http://0.0.0.0:8080 \
    DOTNET_NOLOGO=1 \
    DOTNET_CLI_TELEMETRY_OPTOUT=1 \
    DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1
EXPOSE 8080
ENTRYPOINT ["dotnet", "Chall.dll"]
