FROM alpine:3.22
RUN apk add curl
RUN apk update && apk add \
    git # --no-cache belongs on the command
RUN apk add --no-cache bash && apk add ca-certificates
RUN ["apk", "add", "jq"]
