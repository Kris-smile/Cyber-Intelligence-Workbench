FROM python:3.12.11-slim-bookworm
COPY verify.py /opt/ciw/verify.py
USER 65534:65534
ENTRYPOINT ["python", "-I", "-B", "/opt/ciw/verify.py"]
