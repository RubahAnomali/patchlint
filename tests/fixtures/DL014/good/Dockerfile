FROM alpine:3.22
RUN apk add --no-cache curl
RUN apk --no-cache add git
RUN apk update && apk add \
    --no-cache ca-certificates
RUN ["apk", "add", "--no-cache", "jq"]
RUN echo "example: apk add curl" && apk info
RUN echo apk add curl
# RUN apk add bash
CMD ["apk", "add", "bash"]
