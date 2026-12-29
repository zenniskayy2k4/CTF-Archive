FROM mcr.microsoft.com/dotnet/sdk:10.0-alpine AS build
WORKDIR /app

RUN apk add --no-cache build-base

COPY readflag.c .
RUN gcc -o /readflag -static readflag.c && \
    rm readflag.c

COPY challenge.csproj Program.cs .
RUN dotnet publish -c Release -r linux-musl-x64 --self-contained true -p:PublishSingleFile=true -o out

FROM mcr.microsoft.com/dotnet/runtime-deps:10.0-alpine
WORKDIR /app

COPY --from=build /readflag /readflag
COPY --chown=root:root flag.txt /flag.txt

RUN chown root:root /readflag && \
    chmod 400 /flag.txt && \
    chmod +s /readflag && \
    rm -rf /home

COPY --from=build /app/out .

USER $APP_UID
ENTRYPOINT ["/app/challenge"]
