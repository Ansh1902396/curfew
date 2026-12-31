# The gateway: this program and a list of trusted certificates, nothing else.
FROM gcr.io/distroless/static-debian12
COPY curfew /curfew
ENTRYPOINT ["/curfew"]
