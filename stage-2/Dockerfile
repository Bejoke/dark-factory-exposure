FROM python:3.12-slim

# Install dependencies
COPY requirements.txt .
RUN pip3 install --break-system-packages -r requirements.txt

# Copy application code
WORKDIR /app
COPY app.py .

# Health check using python3 urllib (no curl)
HEALTHCHECK CMD python3 -c "import urllib.request; urllib.request.urlopen('http://localhost:$PORT/health')" || exit 1

# Run the service
ENV PORT=5000
CMD ["python3", "app.py"]
