FROM python:3.12-slim
COPY app.py /app/
ADD bundle.tar.gz /app/
ADD ["sample data.tar", "/data/"]
ADD --checksum=sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef \
    https://example.com/data.tar.gz /tmp/
