FROM python:3.12-slim

LABEL io.modelcontextprotocol.server.name="io.github.R7lab/pr-review-mcp" \
      org.opencontainers.image.title="pr-review-mcp" \
      org.opencontainers.image.description="Zero-dependency offline open-source Git Diff, PR Security, Breaking-Change & SARIF Review MCP server" \
      org.opencontainers.image.url="https://github.com/R7lab/pr-review-mcp" \
      org.opencontainers.image.source="https://github.com/R7lab/pr-review-mcp" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY LICENSE pyproject.toml README.md /app/
COPY pr_review_mcp/ /app/pr_review_mcp/

RUN useradd --system --no-create-home --uid 10001 appuser

USER 10001:10001

ENTRYPOINT ["python3", "-m", "pr_review_mcp", "--stdio"]
CMD []
