FROM python:2.7.18-slim

RUN printf '%s\n' \
    'deb http://archive.debian.org/debian buster main' \
    'deb http://archive.debian.org/debian-security buster/updates main' \
    > /etc/apt/sources.list \
    && apt-get -o Acquire::Check-Valid-Until=false update \
    && apt-get install -y --no-install-recommends git build-essential \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir \
    pycrypto==2.6.1 \
    distorm3==3.5.2 \
    openpyxl==2.6.4 \
    Pillow==6.2.2

RUN git clone --depth 1 https://github.com/volatilityfoundation/volatility.git /opt/volatility

WORKDIR /opt/volatility
ENTRYPOINT ["python", "/opt/volatility/vol.py"]
