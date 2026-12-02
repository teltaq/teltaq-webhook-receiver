FROM python:3.12-slim
WORKDIR /app
COPY python/receiver.py ./
RUN useradd --create-home app && mkdir /data && chown app /data
USER app
ENV PORT=8787 DELIVERIES_FILE=/data/deliveries.jsonl
EXPOSE 8787
CMD ["python", "receiver.py", "--host", "0.0.0.0"]
