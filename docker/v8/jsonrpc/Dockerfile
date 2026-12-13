FROM python:3.12-slim
# Real JSON-RPC 2.0 server via the `jsonrpcserver` PyPI library. The library
# (not stdlib) handles request parsing, method dispatch, and error framing
# per the JSON-RPC 2.0 spec — we only register ETH-style handler methods so
# the dispatcher's Ethereum / Bitcoin / Geth probes land on real RPC
# responders, not a stdlib mimic.
RUN pip install --no-cache-dir jsonrpcserver==5.0.9
WORKDIR /srv
COPY server.py /srv/server.py
EXPOSE 8545/tcp
CMD ["python", "/srv/server.py"]
