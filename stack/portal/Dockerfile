FROM python:3.12-alpine
RUN apk add --no-cache docker-cli && pip install --no-cache-dir flask
WORKDIR /app
COPY app.py .
CMD ["python", "app.py"]
