FROM python:3.12-slim
WORKDIR /app
COPY probe_tls.py /app/probe_tls.py
CMD ["python3", "-u", "/app/probe_tls.py"]
