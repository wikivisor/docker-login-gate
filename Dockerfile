FROM python:3.13-alpine
WORKDIR /app
COPY gate.py gate.css ./
COPY assets/ ./assets/
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 65534:65534
EXPOSE 8080
CMD ["python", "gate.py"]
