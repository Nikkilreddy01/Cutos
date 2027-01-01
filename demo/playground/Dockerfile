FROM node:24-alpine AS planner
COPY dashboard/src/lib/soar.ts demo/playground/plan.mjs /app/
RUN cd /app && node plan.mjs > plan.json

FROM python:3.12-slim
RUN pip install --no-cache-dir clickhouse-connect==0.8.18 confluent-kafka==2.10.1
WORKDIR /app/demo/playground
COPY demo/playground/ .
COPY scripts/security/verify_chain_of_custody.py .
COPY clickhouse/schema.sql clickhouse/hunter_schema.sql /app/clickhouse/
COPY --from=planner /app/plan.json .
ENV VIEWER_BIND=0.0.0.0
