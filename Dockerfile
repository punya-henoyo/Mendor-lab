# Python 3.11: the pinned Flask/Werkzeug set is old on purpose (see requirements.txt) and
# 3.11 is what those versions were released against.
FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
ENV HOST=0.0.0.0 PORT=5000 PYTHONUNBUFFERED=1
CMD ["python", "run.py"]
