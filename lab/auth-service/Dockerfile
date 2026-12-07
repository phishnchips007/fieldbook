FROM golang:1.25-alpine@sha256:1ae0735f00daffa3aaf1363a5184c0d2dc55c78e3db4ec70241cdac97bf84b59 AS build
WORKDIR /src
COPY main.go .
RUN go mod init auth-service && CGO_ENABLED=0 go build -o /auth-service .

FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
COPY --from=build /auth-service /auth-service
USER nobody
ENTRYPOINT ["/auth-service"]
