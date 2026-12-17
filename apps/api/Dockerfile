FROM python:3.12.11-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements*.in requirements*.txt ./
RUN pip install --require-hashes --no-cache-dir -r requirements.txt
COPY . .
RUN useradd --create-home ciw && install -d -m 0700 -o ciw -g ciw /home/ciw/security-digest
USER ciw
CMD ["uvicorn", "ciw.main:app", "--host", "0.0.0.0", "--port", "8000"]
