FROM alpine:3.25

RUN apk add --no-cache \
	ip6tables \
	iproute2-minimal \
	iptables \
	iptables-legacy \
	libqrencode-tools \
	wireguard-go \
	wireguard-tools-wg

COPY vpn /usr/local/bin/vpn

VOLUME /data
EXPOSE 51820/udp
HEALTHCHECK --interval=30s --start-period=5s CMD wg show wg0 >/dev/null

ENTRYPOINT ["vpn"]
CMD ["run"]
