# One image: nginx out front, the auth service on 127.0.0.1:8000 behind it.
# Everything is configured through environment variables, so the image itself
# carries no secrets and can be published publicly.
FROM nginx:alpine

RUN apk add --no-cache python3

COPY app.py /app/app.py
# The nginx entrypoint renders /etc/nginx/templates/*.template with envsubst
# at container start, which is how ${UPSTREAM} gets filled in.
COPY nginx.conf /etc/nginx/templates/default.conf.template
COPY start-auth.sh /docker-entrypoint.d/40-start-auth.sh
RUN chmod +x /docker-entrypoint.d/40-start-auth.sh

RUN mkdir -p /data
VOLUME /data

ENV NGINX_ENVSUBST_FILTER="^UPSTREAM$"
EXPOSE 8080
