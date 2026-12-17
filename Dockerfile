FROM python:3.13-alpine
# The gate needs only Python's standard library: take Alpine's current fixes and drop pip,
# whose bundled packages are the image's only Python dependencies [dc:D-010].
RUN apk upgrade --no-cache && python -m pip uninstall --yes pip
WORKDIR /app
COPY gate.py ./
COPY default-theme/ ./default-theme/
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 65534:65534
EXPOSE 8080
CMD ["python", "gate.py"]
