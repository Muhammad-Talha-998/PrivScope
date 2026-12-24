FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PORT=8080
WORKDIR /app
RUN addgroup --system app && adduser --system --ingroup app app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY privscope/ ./privscope/
USER app
EXPOSE 8080
CMD ["sh","-c","exec uvicorn privscope.app:app --host 0.0.0.0 --port ${PORT:-8080} --no-access-log"]
