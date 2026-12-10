FROM golang:1.22-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /phantasma ./cmd/phantasma

FROM gcr.io/distroless/static:nonroot
COPY --from=build /phantasma /phantasma
USER nonroot
ENTRYPOINT ["/phantasma"]
