FROM debian:12-slim
RUN curl -fsSL -o /tmp/app.tgz https://example.com/app.tgz
RUN curl -u kevin:secret -H "X-Key: k" https://example.com/api
RUN curl -fsSLo kubectl https://dl.k8s.io/release/v1.31.0/bin/linux/amd64/kubectl
RUN wget -q https://example.com/tool.tar.gz
RUN pip install --index-url https://pypi.example.com/simple requests
RUN echo "never use curl -k or --no-check-certificate" # a note, not a command
RUN ls -k /tmp
RUN printf '%s\\n' 'note; curl -k https://example.com; note'
RUN printf '%s\\n' 'note # text' && curl -fsSL https://example.com
CMD ["bash"]
