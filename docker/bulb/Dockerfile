FROM ubuntu:22.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y \
    python3 net-tools curl \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /bulb
COPY bulb_server.py .
COPY entrypoint.sh .
RUN chmod +x entrypoint.sh
EXPOSE 80 23 9001
ENTRYPOINT ["./entrypoint.sh"]
