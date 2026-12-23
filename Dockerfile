FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTDF_STATE=/state
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && groupadd -g 10001 pytdf && useradd -u 10001 -g 10001 -M pytdf
COPY pytdf /app/pytdf
USER 10001:10001
EXPOSE 8080
CMD ["gunicorn","--bind","0.0.0.0:8080","--workers","2","--threads","2","--timeout","60","--worker-tmp-dir","/tmp","pytdf.wsgi:application"]
