FROM ubuntu:22.04
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y \
    ffmpeg \
    python3 \
    python3-pip \
    net-tools \
    curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /camera
COPY camera_server.py .
COPY admin_panel.py .
COPY entrypoint.sh .
RUN chmod +x entrypoint.sh

EXPOSE 80 554 23 8080

ENTRYPOINT ["./entrypoint.sh"]
