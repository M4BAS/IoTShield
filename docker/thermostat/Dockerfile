FROM ubuntu:22.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y \
    python3 net-tools curl \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /thermostat
COPY thermostat_server.py .
COPY entrypoint.sh .
RUN chmod +x entrypoint.sh
EXPOSE 80 23 8080 9002
ENTRYPOINT ["./entrypoint.sh"]
