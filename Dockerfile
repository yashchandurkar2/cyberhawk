FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
# train the demo model once while building, so the first start is instant
RUN python -m cyberhawk train
ENV CYBERHAWK_HOST=0.0.0.0
EXPOSE 8000
# Run with:  docker run -p 127.0.0.1:8000:8000 cyberhawk
# The dashboard has no login, so publish the port on 127.0.0.1 only, as above.
CMD ["python", "-m", "cyberhawk", "serve"]
