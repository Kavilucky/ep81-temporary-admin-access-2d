FROM python:3.12-slim
WORKDIR /app
RUN pip install --no-cache-dir "psycopg[binary]>=3.2,<4" "PyJWT[crypto]>=2.10,<3"
COPY core.py cf_access.py guard.py /app/
ENV PYTHONUNBUFFERED=1
CMD ["python","guard.py"]
