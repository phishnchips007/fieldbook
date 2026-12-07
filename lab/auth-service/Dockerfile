FROM golang:1.25-alpine AS build
WORKDIR /src
COPY main.go .
RUN go mod init auth-service && CGO_ENABLED=0 go build -o /auth-service .

FROM alpine:3.22
COPY --from=build /auth-service /auth-service
USER nobody
ENTRYPOINT ["/auth-service"]
