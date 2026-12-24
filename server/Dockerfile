FROM --platform=$BUILDPLATFORM golang:1-alpine AS https
ARG TARGETOS TARGETARCH
COPY https /src
RUN cd /src && CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /vpn-https .

FROM alpine:3.25

RUN apk add --no-cache \
	ip6tables \
	iproute2-minimal \
	iptables \
	iptables-legacy \
	libqrencode-tools \
	wireguard-go \
	wireguard-tools-wg

COPY --from=https /vpn-https /usr/local/bin/vpn-https
COPY vpn /usr/local/bin/vpn

VOLUME /data
EXPOSE 51820/udp 8443/tcp
HEALTHCHECK --interval=30s --start-period=5s CMD wg show wg0 >/dev/null

ENTRYPOINT ["vpn"]
CMD ["run"]
