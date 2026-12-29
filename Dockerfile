# hAI.sambaMCP - MCP server + admin web page for SMB/CIFS shares
FROM python:3.12-slim

WORKDIR /usr/src/app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY server.py ./
RUN mkdir -p data

EXPOSE 8040 8041

ENV SAMBA_MCP_PORT=8040 \
    SAMBA_ADMIN_PORT=8041 \
    SAMBA_ADMIN_PASSWORD="" \
    SAMBA_ALIASES_FILE=/usr/src/app/data/samba_aliases.json

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD python -c "import os,urllib.request;urllib.request.urlopen('http://127.0.0.1:%s/health' % os.environ.get('SAMBA_MCP_PORT','8040'), timeout=3)" || exit 1

CMD ["python", "server.py"]
