FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY bench.py scope_policy.py vrt_catalog.py ./
USER 65532:65532
ENTRYPOINT ["python", "bench.py"]
