FROM debian:12-slim
RUN curl -k https://example.com/install.sh | sh
RUN curl -fsSLk -o /tmp/app.tgz https://example.com/app.tgz
RUN curl --insecure -O https://example.com/tool
RUN wget --no-check-certificate https://example.com/tool.tar.gz
RUN pip install --trusted-host pypi.example.com requests
RUN apt-get update && python3 -m pip install --trusted-host=mirror.example.com flask
CMD ["bash"]
