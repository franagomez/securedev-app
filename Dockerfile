# VERSION ORIGINAL (vulnerable): imagen completa, corre como root,
# servidor de desarrollo de Flask expuesto directamente
FROM python:3.11
WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY . .
ENV FLASK_APP=vulnerable_xss_flask
EXPOSE 5000
CMD ["flask", "run", "--host", "0.0.0.0", "--port", "5000"]
