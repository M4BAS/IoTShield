FROM ubuntu:22.04
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y \
    python3 \
    python3-pip \
    dnsmasq \
    net-tools \
    curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /router
COPY router_server.py .
COPY dns_rebind.py .
COPY entrypoint.sh .
RUN chmod +x entrypoint.sh

EXPOSE 80 443 53 8080 23

ENTRYPOINT ["./entrypoint.sh"]
